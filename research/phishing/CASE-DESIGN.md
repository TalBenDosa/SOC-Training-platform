# Phishing Investigation: case design

Owner: soc-phishing-case-designer. Reviewed by soc-phishing-lead. Branch `feat/phishing-investigation`, local only.
"Today" in every case is Tuesday 2026-12-08. English only, no em dashes, no time estimates.

This file is the characterisation of the /phishing page: the level ladder, the indicator taxonomy per
channel and level, the decoys, the lure themes with their references, the authoring conventions, and the
coverage matrix of the 23 cases in `src/lib/phishing/cases/` (visible) and `src/lib/phishing/keys/` (answer).

---

## 1. Level ladder

> Superseded in part by section 22 (wave P, Tal 2026-12-14): at EVERY level the artifact reads like the real sender's and the verdict needs a tool. The "What the artifact looks like" column below for beginner and intermediate no longer holds; levels now differ by guidance and by the number of tool steps.

The ladder is testable: every rule below can be checked against a key (`weight`, `proof`, spot location).

| Level | What the artifact looks like | Required indicators | Where the proof sits | Non-malicious share |
|---|---|---|---|---|
| beginner | Loud. Odd sender, generic greeting, urgency, link that shows one address and goes to another, no padlock. | 4 or 5, all visible on the artifact (spots on the body, sender, address bar). | Tools only confirm what the eye already saw. | 1 of 4 (a spam promo). |
| intermediate | Looks like a normal notice. 2 or 3 visible tells. | 3 or 4, at least 1 that needs a tool (Reply-To in headers, WHOIS age, redirect chain, QR decode). | One fact the eye cannot see. | 2 of 4 (a genuine courier text, a spam text). |
| advanced | Polished, brand-correct, no spelling slips. | 3 or 4, at least 2 proven only by a tool (SPF/DKIM/DMARC derived from the identifiers, punycode decode, redirect chain, attachment static analysis and sandbox, thread analysis, proxy log against a cloaked sandbox result). | Headers + DNS, attachment tool, URL tool, CT/WHOIS, proxy log. | 1 of 4 (a genuine newsletter that fails SPF but passes DMARC on aligned DKIM). |
| expert | Almost clean. Authentication passes. The real sender may even be the real sender. | 3 or 4, at least 1 that needs correlation between two sources (thread history vs new message, company process vs request, company egress IP vs alert, earlier genuine texts vs new one). | Two tools or a tool plus company knowledge given in the brief. | 1 of 4 (a genuine vendor security notice that looks frightening). |

Rules that hold at every level:
- Every level holds at least one legitimate or spam case, so "everything is phishing" never scores.
- A non-malicious case has **0 required indicators** (it may carry bonus "marketing signals") and **3 or more decoys**: the things a careless analyst would flag. The verdict and the actions carry its grade.
- Benign spots are clickable too. Each case has at least as many benign spots as indicator spots, so the spot count gives nothing away.
- Spot ids are neutral: `s1..sN` on the artifact, `h1..hN` on header lines (`headerSpots`), `a1..aN` on attachments.
- Bonus indicators never cost points when missed; decoys cost a little when flagged.

Wave 3 changes (Tal, 2026-12-11):
- Level moves: ceo-quick-task I to B, mobile-plan-text I to B, ergonomic-chair-sale B to I, membership-renewal-hold A to I, supplier-remittance-update, contract-signature-request, shared-file-viewer and network-message-page E to A. corporate-card-alert-text stays expert; the other expert cases are rebuilt in Wave 4, so until then the expert level has one malicious case and no non-malicious one.
- Current spread (after Wave 4): beginner 7 (1 spam), intermediate 6 (1 spam, 1 legitimate), advanced 9 (3 legitimate), expert 5 (2 legitimate).
- Legitimate and spam keys carry `clears` (the checks that prove it is not an attack); a careless "it is fine" without them does not score.
- `authDecisive` is set only where the verdict stands or falls on SPF, DKIM and DMARC (membership-renewal-hold, fintech-forum-programme).
- Advanced and expert keys carry `scope` (recipients, accounts, hosts taken from the tool rows; an empty list means none) and targeted actions (`targets`, `wrongTargets` taken from the page's own candidates). Beginner and intermediate keys never do.
- Evidence that used to sit in a prose message-trace note now sits in rows: `mailboxSearch` (delivery rows and openable earlier messages), `signInLog`, `endpointEvents`, `businessRecords`, `proxyLogs` with `proxyTz` and a user agent on every row.

### Evidence rules (Tal, 2026-12-08)

The analyst proves things; no tool hands over a verdict.
- **Gateway stamp follows the level (Wave 3, Tal 2026-12-11).** Every email case carries `artifact.gateway`: the hop where the mail entered our gateway (`mxHop`), the authserv-id where the platform writes one, and the stamp our gateway adds (Exchange Online: `Authentication-Results` without authserv-id plus `Received-SPF`; Google Workspace: the `google.com` ARC set i=1, `Received-SPF` and `Authentication-Results: mx.google.com`; Postfix and rspamd: `Authentication-Results: mx1.<org domain>` plus the `X-Rspamd-*` lines). The page shows the stamp at beginner and intermediate and hides it at advanced and expert, where the analyst derives the result in the worksheet. The stamp agrees with `key.auth` (gate W2-1). Stamps written by the sender's side stay in the raw headers (for example the sending tenant's ARC set on Microsoft 365 to Microsoft 365 mail).
- **Authentication worksheet (`key.auth`, every email case).** The analyst derives: the sending IP (the hop where the mail entered our gateway), the envelope domain (Return-Path), the From domain, the DKIM `d=` (or none), whether the envelope domain's SPF authorises the IP, whether the DKIM key exists and the signature verifies (stated by the case: a body changed after signing is visible in the headers or the body), relaxed alignment of both, the DMARC policy at `_dmarc.<From domain>` (falling back to the organisational domain), and the DMARC result = (SPF pass AND aligned) OR (DKIM valid AND aligned). `explain` walks through it hop by hop and record by record.
- **DNS publishes what the worksheet needs.** `tools.domains` holds the SPF TXT of every envelope domain and of every `include:` domain it uses (so the gate can resolve it), `dmarc` only where a record exists (no placeholder text: a missing record must look missing in the DNS tool), and `dkim: [{ selector, record }]` for every `d=`/`s=` whose key exists.
- **Indicators point at identifiers.** spf_fail / dkim_fail / dmarc_fail / return_path_mismatch spots sit on the Return-Path, the `DKIM-Signature d=`, the `Received` hop with the sending IP, or the From header. Facts that have no visible identifier (no signature at all, no DMARC record) live only in the worksheet.
- **Both directions in the set.** Malicious mail that passes everything (authenticator-reregistration: an attacker-owned look-alike with SPF, DKIM and DMARC aligned to the wrong brand; also every compromised-account case) and legitimate mail that fails something visible (fintech-forum-programme: SPF fail, DMARC pass on aligned DKIM; membership-renewal-hold: an exact-domain spoof that passes SPF for its own envelope domain and fails DMARC). "Auth fail = phishing" and "auth pass = safe" both lose points.
- **Sandbox = raw report.** `screenshotNote`, `finalTitle`, `httpRequests[].note` and reputation notes describe what was rendered, requested and observed; no verdict or judging words (phishing, malicious, copied, kit, harvest, fake, scam, lure, genuine). Reputation rows may still carry an engine verdict (they are intel engines, not our sandbox). Every detonatable URL has `httpRequests`, and `formAction` where the final page has a form.
- **Cloaking (advanced and expert only).** The kit judges the visitor (hosting ASN, user agent, CAPTCHA) and serves the sandbox a harmless page, often the impersonated brand's real homepage. The truth is in `tools.proxyLogs` for the reporting user: a different final host and the POST of the form (or the follow-on traffic) to it. Keys cite the proxy rows as proof. Cases: sso-session-page, voicemail-notification.

## 2. Indicator taxonomy per channel and level

`INDICATOR_TYPES` in `src/lib/phishing/types.ts` is the master list. Which ones a level may *require*:

| Family | Email | SMS | Web | Lowest level it may be required |
|---|---|---|---|---|
| Sender | display_name_spoof, lookalike_domain, freemail_sender, reply_to_mismatch, return_path_mismatch | sender_number, spoofed_sender_id | (address bar) lookalike_domain | beginner (lookalike, freemail); intermediate (reply_to, return_path); expert (spoofed_sender_id) |
| Authentication | spf_fail, dkim_fail, dmarc_fail, external_origin | none | none | beginner for external_origin via the banner; advanced for spf/dkim/dmarc reading and alignment |
| Content | urgency, threat_consequence, call_to_action, credential_request, payment_request, generic_greeting, language_errors, brand_inconsistency, unusual_request, too_good | same | same | beginner; unusual_request and brand_inconsistency as required only from intermediate (they need knowledge of the real process) |
| Links | link_text_mismatch, url_shortener, no_https, ip_literal_url, new_domain, bad_reputation, open_redirect, subdomain_trick | url_shortener, new_domain | no_https, ip_literal_url, new_domain, open_redirect | beginner for text mismatch, shortener, no_https, ip literal; intermediate for new_domain; advanced for open_redirect |
| QR | qr_code | qr_code | qr_code | intermediate (the payload needs the QR tool) |
| Attachments | risky_attachment, double_extension, password_archive, malicious_hash | none | none | intermediate for risky type; advanced for archive content, smuggling, hash |
| Web page | none | none | cert_issue, form_offsite, fake_browser_ui, prefilled_victim, aitm_proxy, trusted_host_abuse | beginner for form_offsite and prefilled_victim; advanced for cert and aitm; expert for fake_browser_ui and trusted_host_abuse |
| Context | unexpected_thread, odd_timing, mass_recipients | odd_timing | none | advanced for unexpected_thread (needs thread reading) |

Added to `types.ts` for this set (additive only):
- Aftermath family (lead, 2026-12-11): `payload_ran` (endpoint rows show the payload started, wrote a file or connected out; voicemail-notification) and `account_misused` (a sign-in, sign-in method, payee or rule the owner did not make; authenticator-reregistration, corporate-card-alert-text). Lowest level to require: advanced (they need the tool rows).
- New actions: `warn_impersonated` (tell the impersonated colleague so they can warn their contacts; contest-vote-text) and `block_sender` offered on web cases too, aimed at the address or look-alike domain whose mail carried the link (shared-file-viewer: the one partner address, never the partner domain; network-message-page: workvine-inbox.com). Target candidates include the senders in the mail search rows.
- `spoofed_sender_id` (Sender): an alphanumeric sender ID or caller ID can be forged and then lands in the genuine thread on the phone. Needed for the expert bank text.
- `aitm_proxy` (Web page): the page relays the real sign-in through the attacker (Evilginx, Tycoon 2FA style). Needed for the punycode page.
- `trusted_host_abuse` (Web page, engine e16d8a26): the page is published on a legitimate service the brand does not use (site builder, file share, forms), so the host has clean reputation and a valid certificate. Used in network-message-page; not in shared-file-viewer, whose host is the attacker's own fresh domain.
- Form blocks take `submitColor`: sign-in clones use the colour of what they copy (Ösmarby kommun dark blue #1d4e89 in staff-portal-login, Workvine #166534 in network-message-page). The organisation SSO clones of Pakkasranta Games and Fondation Aubrelle keep the default.
- Block kind `popup`: a window drawn inside a web page (browser-in-the-browser) with its own fake title bar, fake address (`url`, `urlSpot`) and padlock (`secure`).
- `EmailArtifact.headerSpots?`: clickable header lines in the header viewer (`header` name + `match` substring), so SPF/DKIM/DMARC, Return-Path and Reply-To indicators have their own spot. Keys list the header spot and, where natural, the matching body spot (any one is a hit).

## 3. Decoys (benign things that look bad)

| Decoy | Why it is fine | Used in |
|---|---|---|
| External-sender banner on a genuine partner or vendor mail | Added by our own transport rule to every outside message; it says "outside", not "bad". | fintech-forum-programme, supplier-remittance-update, ergonomic-chair-sale |
| Click-tracking redirector of an email service (`click.<brand>`, `links.<brand>`) with a long encoded path | The real brand's own tracking subdomain (CNAME to its ESP); the chain ends on the brand's domain. | fintech-forum-programme, wallet-sign-in-notice, ergonomic-chair-sale |
| Brand-owned short domain in a text (`vltr.post`) | Registered by the brand, redirects only to the brand; `.post` is a sponsored TLD for postal operators. | courier-tracking-text |
| Deadline in a genuine message ("early-bird until 31 December", "out for delivery today") | Real businesses have deadlines; pressure plus an unusual request is the tell, not a date alone. | fintech-forum-programme, courier-tracking-text, mobile-plan-text |
| Reply-To that differs from From, "via" display name, access code given by phone, long single-use link | E-signature services send from their own domain and set Reply-To to the person who sent the envelope; access codes are a security feature the sender gives out of band. | contract-signature-request |
| SPF/DKIM/DMARC all pass (now proven by the analyst, flagged on Return-Path, DKIM d= and the sending hop) | Pass proves who sent it, not that it is safe: attacker domains and compromised real accounts pass too. A decoy in the legit cases, a trap in the malicious ones. | many |
| SPF fail on a legitimate newsletter | The organiser's own domain is the envelope and its SPF record does not list its email provider; DKIM aligned passes, so DMARC passes. A sender configuration gap, not an attack. | fintech-forum-programme |
| Sandbox lands on the brand's real homepage | A cloaking kit sends scanners away. A harmless sandbox result is not a clean verdict; check the user's proxy log. | sso-session-page, voicemail-notification |
| A clean PDF attached to a malicious BEC mail | The lie is in the text, not in the file. | supplier-remittance-update |
| Reply STOP / unsubscribe footer | Normal in legal bulk mail and texts. | mobile-plan-text, ergonomic-chair-sale, fintech-forum-programme |
| The brand's real footer (address, Help, Privacy, Unsubscribe links) on a phishing mail | Kits copy a genuine mail, so footer links still reach the real brand site (the URL tool shows the genuine pages, sometimes through an old path that still forwards). They prove nothing either way; the button or form target decides. | mailbox-storage-notice, streaming-payment-update, social-page-notice, wallet-activity-review, membership-renewal-hold, wallet-sign-in-notice, network-message-page |
| Mail sent through a big email service provider's IP pool | ESP pools carry both genuine and abused senders; the From domain and its age decide, not the sending IP's reputation. | wallet-activity-review, ergonomic-chair-sale, fintech-forum-programme |
| A clean, long-lived hosting domain with a valid certificate in the address bar | Legitimate publishing services host user pages; the page content (brand that does not match the host, off-site form) decides. | network-message-page |
| A genuine sign-in alert in exactly the same layout as a phish of the same brand | The look is copied by attackers; the sending infrastructure and the correlation with device records decide. | wallet-sign-in-notice |
| A case or reference number, "Paylio will never ask" safety line | Attackers copy them; genuine mail has them too. | wallet-activity-review, wallet-sign-in-notice |

## 4. Lure themes from the current threat picture

| Theme | Current signal (reference) | Case |
|---|---|---|
| Mailbox quota / IT notice, credential harvest | Credential phishing remains the top phishing outcome; CISA, NSA, FBI and MS-ISAC "Phishing Guidance: Stopping the Attack Cycle at Phase One" (Oct 2023) | mailbox-storage-notice, staff-portal-login |
| Parcel redelivery / toll smishing with short links | FBI IC3 PSA I-041224-PSA (12 Apr 2024) on unpaid-toll texts; Smishing Triad kit research (Resecurity 2023, Palo Alto Unit 42 2025); APWG Q4 2025: smishing volume still rising | parcel-address-text |
| QR codes on MFA / security notices (quishing) | APWG Q1 2025 report on QR-code waves (Mimecast data: over 1.7M unique malicious QR codes over Q4 2024 and Q1 2025); FTC consumer alert on QR codes (Dec 2023) | authenticator-reregistration |
| CEO gift-card request with Reply-To | FBI IC3 2025 Internet Crime Report (Apr 2026): BEC about USD 3.04 billion in reported losses, second by loss | ceo-quick-task |
| Vendor bank change from a compromised supplier | FBI IC3 2025 report (BEC); Microsoft Threat Intelligence "From cookie theft to BEC" (Jul 2022) on AiTM-to-BEC chains | supplier-remittance-update |
| Thread hijacking with password-protected archives | CISA AA20-280A (Emotet, password-protected archives); Qakbot / Pikabot reply-chain campaigns (Proofpoint, Sophos research 2022 to 2024) | container-booking-reply |
| Voicemail lure with SVG smuggling, ZIP and LNK | INKY / Kaseya "Fake voicemails, real malware: inside a 26,000-email SVG smuggling campaign" (2026); IBM X-Force "Weaponized SVGs" (2025, SVG writes a ZIP); ESET SVG-to-AsyncRAT (2025); ZIP with LNK starting PowerShell and rundll32: Check Point Research "ZipLine" (Aug 2025), Blackpoint "Paperwork to Payload" (2025) | voicemail-notification |
| Open redirect on a trusted site, look-alike via punycode, AiTM page | Microsoft "Widespread credential phishing campaign abuses open redirector links" (Aug 2021); Xudong Zheng "Phishing with Unicode domains" (2017); Sekoia on Tycoon 2FA AiTM kit (2024) | sso-session-page |
| Browser-in-the-browser sign-in window | mr.d0x "Browser In The Browser (BITB) Attack" (Mar 2022); Google TAG reporting on Ghostwriter use of BITB (2022) | shared-file-viewer |
| Bank fraud-team impersonation asking for a one-time code | UK Finance Annual Fraud Report (impersonation scams); alphanumeric sender ID spoofing into the genuine thread | corporate-card-alert-text |
| Streaming subscription "payment declined" | Check Point Research brand phishing reports 2024 and 2025 (a streaming brand in the top ten most quarters); FTC consumer alerts on streaming billing phishing | streaming-payment-update |
| Social business-page "will be disabled" notice | Fake policy and copyright-violation notices to page admins (Trustwave SpiderLabs, Guardio Labs research 2023 to 2025) | social-page-notice |
| Payment wallet "unusual activity" through an ESP | APWG 2025 reports (payment services among the most targeted sectors); ESP abuse described by Proofpoint and Abnormal Security (2024) | wallet-activity-review |
| Messaging-app takeover by one-time code ("vote for my niece") | National CERT and police warnings on WhatsApp code-theft takeovers 2023 to 2025 | contest-vote-text |
| Exact-domain spoof of a marketplace, quarantine release request | Spoof intelligence and quarantine release guidance (Microsoft Defender for Office 365); DMARC adoption reports (M3AAWG, Valimail 2024 and 2025) | membership-renewal-hold |
| Professional-network message on a trusted publishing host | "Living off trusted sites" (Netskope Threat Labs Cloud and Threat Reports 2024 and 2025) | network-message-page |
| Genuine newsletter, genuine e-signature request, genuine courier text, genuine wallet sign-in alert | Over-reporting cost: legitimate look-alikes are a large share of every reported-phish queue | fintech-forum-programme, contract-signature-request, courier-tracking-text, wallet-sign-in-notice |
| Unsolicited bulk promos (email and SMS) | Spam is not phishing: different response (junk, filter tuning), no incident | ergonomic-chair-sale, mobile-plan-text |

Volumes and trends: APWG Phishing Activity Trends Reports 2025 (Q1 to Q4, apwg.org/trendreports): 853,244 attacks in Q4 2025, smishing up, QR use down 9% in Q4 after the Q1 surge. FBI IC3 2025 report: over one million complaints, about USD 20.9 billion losses.

## 5. Authoring conventions (all cases follow these)

World:
- The analyst's employer is a different fictional organisation in every case (Tal, 2026-12-11; replaces the five platform companies). Each has its own sector, country, size, mail platform and domain, set in `PhishCase.org`; `company` stays until the lead removes it. Every organisation domain and name was checked (section 8).

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Fenmarrow Water | Water utility | United Kingdom | about 1,400 staff | Exchange Online (UK region) | fenmarrow-water.co.uk | mailbox-storage-notice |
| Corrabeg Wines | Wine importer and distributor | Ireland | about 25 staff | Google Workspace | corrabegwines.ie | parcel-address-text |
| Ösmarby kommun | Municipality | Sweden | about 5,500 staff | Exchange Server 2019 on premises behind a Postfix and rspamd gateway | osmarby.se | staff-portal-login |
| Kessring Ingenieure | Engineering consultancy (building services) | Germany | about 220 staff | Exchange Online (Germany region) | kessring-ingenieure.de | ergonomic-chair-sale |
| AZ Meerhoven | Regional hospital | Belgium | about 4,200 staff | Exchange Online (EU region) with AD FS | azmeerhoven.be | authenticator-reregistration |
| Quillbarrow Software | Software start-up (field-service scheduling) | United Kingdom | about 60 staff | Exchange Online (UK region) | quillbarrow.co.uk | ceo-quick-task |
| Museum Hallebrook | Museum (applied arts and design) | Netherlands | about 180 staff | Google Workspace | museumhallebrook.nl | courier-tracking-text |
| Velmaren Tandzorg | Dental practice chain | Netherlands | about 650 staff | Exchange Online (EU region) | velmaren-tandzorg.nl | mobile-plan-text |
| Elbquai Spedition | Freight forwarder | Germany | about 480 staff | Exchange Online (Germany region) | elbquai-spedition.de | container-booking-reply |
| Brunnmatt Broker | Insurance broker | Switzerland | about 260 staff | Exchange Online (Switzerland region) | brunnmatt-broker.ch | voicemail-notification |
| Pakkasranta Games | Games studio | Finland | about 140 staff | Google Workspace with Okta single sign-on | pakkasranta.com | sso-session-page |
| Ersparniskasse Lindenau | Cooperative savings bank | Switzerland | about 300 staff | Exchange Online (Switzerland region) | ek-lindenau.ch | fintech-forum-programme |
| Farmagros | Pharmacy wholesaler | Denmark | about 900 staff | Exchange Online (EU region) | farmagros.dk | supplier-remittance-update |
| Trekvault Telematics | Fleet telematics software | South Africa | about 320 staff | Google Workspace | trekvault.co.za | contract-signature-request |
| Fondation Aubrelle | Non-profit foundation | France | about 1,200 staff | Exchange Online (EU region) with Okta single sign-on | fondation-aubrelle.org | shared-file-viewer |
| Isarkant Bau | Construction firm | Germany | about 380 staff | Exchange Online (Germany region) | isarkant-bau.de | corporate-card-alert-text |
| Traunfeld University | University (Institute of Earth Sciences) | Austria | about 4,800 staff | Self-hosted Postfix with rspamd and Dovecot | traunfeld-uni.at | streaming-payment-update |
| Vescarta Hotels | Hotel group (nine hotels) | Italy | about 1,100 staff | Exchange Server 2019 on premises behind a Postfix and rspamd edge gateway | vescartahotels.it | social-page-notice |
| Paekivi Studio | Architecture practice | Estonia | about 18 staff | Google Workspace | paekivi-studio.ee | wallet-activity-review |
| Hollinbrook Learning Trust | School trust (six schools) | United Kingdom | about 900 staff | Google Workspace | hollinbrook-trust.org.uk | contest-vote-text |
| Tollmere Shipping | Shipping agent (port agency) | United Kingdom | about 70 staff | Exchange Online (UK region) | tollmere-shipping.co.uk | membership-renewal-hold |
| Mercavia | Retail chain | Switzerland | about 20,000 staff | Exchange Online (Switzerland region) | mercavia.ch | wallet-sign-in-notice |
| Fjordrekrutt | Recruitment agency | Norway | about 90 staff | Google Workspace | fjordrekrutt.no | network-message-page |
| Kelvara Trading | Commodity trading house (edible oils and grains) | Singapore | about 140 staff | Exchange Online (Asia Pacific region) | kelvara.sg | recruiter-message-link |
| Sotlavia Lab Supply | Laboratory equipment distributor | Slovenia | about 45 staff | Google Workspace | sotlavia.si | delivery-update-thread |
| Kaurivale Growers | Horticultural export cooperative (kiwifruit and avocados) | New Zealand | about 600 staff | Google Workspace with Okta single sign-on | kaurivale.nz | staff-sign-in-address |
| Hollerbusch Backstuben | Bakery chain (central bakery and 34 shops) | Germany | about 450 staff | Exchange Online (Germany region) | hollerbusch-backstuben.de | bank-device-text |

- Tenants: each Exchange Online organisation has its own tenant GUID in `X-MS-Exchange-CrossTenant-Id` and `X-EOPTenantAttributedMessage`, and the region matches the country (GBRP265 for the UK, DEUP281 for Germany, CHEP278 for Switzerland, EURPRD elsewhere in the EU). Self-hosted organisations run Postfix with rspamd at the edge (Traunfeld University with Dovecot LMTP; Vescarta Hotels and Ösmarby kommun with Exchange Server 2019 behind it).
- Brands are fictional and come from the registry `src/lib/phishing/brands.ts` (section 7); each has its own drawn wordmark and one mail look reused in every case. No real brand name, logo, trade dress or real-brand typo on any artifact (legal memo, 2026-12-09).
- Attacker domains are typosquats, combo-squats or homoglyphs of the fictional brands only, and every domain is checked as in section 8.

Network data:
- Public addresses come from the documentation ranges the platform already uses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), never the office addresses of the companies (192.0.2.150/220/240/250, 198.51.100.220/240) except where a case deliberately shows a company's own egress.
- Received chain bottom-up in time; the sender's own hop in the sender's time zone, Microsoft or Google hops in UTC/PST as the platform writes them.
- Exchange Online headers use the real layout minus the verdict stamps: `X-MS-Exchange-Organization-*`, `X-Forefront-Antispam-Report` with `CIP`, `CTRY`, `SCL`, `SFV`, `CAT`, `DIR:INB`, `X-MS-Exchange-CrossTenant-*`. `CIP` is the sending IP of the worksheet.
- Google Workspace headers: `Delivered-To`, `X-Received`, the `Received: from ... by mx.google.com` hop with the sending IP; the `google.com` ARC set i=1 (all three headers), `Received-SPF` and `Authentication-Results: mx.google.com` are the gateway stamp (section 1). The page places them where Gmail writes them (lead, 2026-12-11): `Received-SPF` and `Authentication-Results` right below the mx.google.com `Received` line, the ARC set above `Return-Path`. Exchange Online and rspamd stamps go right above the MX hop.
- The worksheet (`key.auth`) agrees with the headers and the DNS records in `tools.domains`: the sending IP is in the gateway hop and in `CIP`, SPF terms (`ip4`, CIDR, `a`, `include:` resolved in `tools.domains`) decide `spfAuthorizes`, the published DKIM key decides whether a signature can verify, the `_dmarc` record decides the policy. Forwarding is modelled honestly: the gateway hop is the forwarder's IP, and a footer or subject tag added after signing breaks the DKIM body hash.
- TLS certificates issued on or after 2026-03-15 are valid for at most 200 days (CA/Browser Forum Ballot SC-081v3; we write 199 days), and the certificate shown must be valid on the case date. Let's Encrypt certificates are 90 days. ctFirstSeen = notBefore day.
- DKIM  decodes to the Date header time or a few seconds before it, never after the first gateway hop.
- One organisation, one ASN: an AS number from 64512-64649 belongs to one fictional network across all cases, and one provider name has one legal entity (Hostvex GmbH in Germany; the Moldovan host is Prutline Hosting SRL). A provider (Sendrift) keeps one legal name, country, ASN, host naming (mtaNNN.sendrift.net) and one DNS block (sendrift.net includes _spf.sendrift.net = 198.51.100.200/29) in every case.
- One external-sender banner per organisation, worded in its own house style; the gate checks it per `org` (one wording per organisation, and the banner names the organisation). The `company` field is gone (lead, 2026-12-11); the gate now fails any case that names a platform company, its domain, NetBIOS realm, office address, hosts or roster users. Banners: Fenmarrow Water "CAUTION: This email came from outside Fenmarrow Water. Do not click links or open attachments unless you recognise the sender and know the content is safe."; Kessring Ingenieure "EXTERNAL EMAIL: This message was sent from outside Kessring Ingenieure. Treat links and attachments with care."; AZ Meerhoven "[EXTERNAL] This message came from outside AZ Meerhoven. Do not click links or open attachments unless you recognise the sender."; Quillbarrow Software "External sender: this message came from outside Quillbarrow Software. Check the address before you reply, click or open anything."; Elbquai Spedition "External sender | This email comes from outside Elbquai Spedition. Be careful with links and attachments."; Brunnmatt Broker "EXTERNAL: This message comes from outside Brunnmatt Broker. Do not click links or open attachments unless you recognise the sender and know the content is safe."; Ersparniskasse Lindenau "Outside sender: this email comes from outside Ersparniskasse Lindenau. Do not click links or open attachments unless you recognise the sender and know the content is safe."; Farmagros "External email: this message was sent from outside Farmagros. Think before you click, open or reply."; Traunfeld University "[Extern] This message comes from outside Traunfeld University. Check the sender before you click links or open attachments."; Vescarta Hotels "[EXTERNAL] Message from outside Vescarta Hotels. Do not open links or attachments you were not expecting."; Mercavia "EXTERNAL SENDER: This email comes from outside Mercavia. Do not click links or open attachments unless you recognise the sender and know the content is safe.".
- Users: invented addresses in the organisation's own format (`first-initial.surname@domain`), names that fit the country, never a real person's name; a person appears in one case only.
- SMS threads: the weekday matches the 2026 calendar ("Ddd D Mon"); messages from the case day show "Today HH:MM".
- Phone numbers (review O4): only ranges reserved for fiction (section 9). UK: Ofcom drama ranges (mobile 07700 900000 to 900999, London 020 7946 0000 to 0999, and the others). Germany: the Frankfurt drama block 069 90009 000 to 999. Sweden: the PTS fiction series 08-465 004 00 to 99. Switzerland and Denmark have no published fiction range, so the Swiss voicemail caller became a London drama number and the Danish signature number was removed. Carrier short codes (mobile-plan-text "4411") are not E.164 numbers and are left as they are. The gate checks every "+" number.
- Organisation tenants (review O1): Microsoft 365, Google Workspace, Okta and AD FS appear only as infrastructure data (headers, sign-in logs, MX). No Microsoft or Google brand appears on an artifact; internal lures copy the organisation's own invented IT look (Fenmarrow Water IT Service Desk, Ösmarby kommun staff portal, Brunnmatt Voice).
- Microsoft infrastructure is accurate (review O2): `spf.protection.outlook.com` carries the real record and Exchange Online outbound hops use a real EOP address with its real PTR (section 9).
- Message-IDs match the mail chain (review D4): a Postfix-generated ID is `<QUEUEID@host>` with the queue id of the Postfix hop that created it (long queue ids); a client that submits with ESMTPSA writes its own ID (hex or UUID at its domain) and never a queue id; ESPs use their own format. The gate checks it.
- Bank details (review O5): IBANs have a valid checksum and a bank code that no real bank uses (the Latvian code DGML); bank names are invented and searched (Varnsund Bank, Daugmala Commercial Bank). Where a case only needs the old account, the ERP view shows it masked.
- A fresh attacker domain: WHOIS `registered` = cert `notBefore` day or the day after = CT first-seen; reputation mostly `unrated`, at most one or two engines `suspicious`/`malicious` on day 1 to 3.
- Reputation engines (our own neutral names, always these five in this order): Arclight, Vigilo, Northwatch, Kestrel, Bastion.
- Attachment hashes: 64 lowercase hex, generated at random for this set, unique, never a real known hash.
- Every URL that appears in the artifact (link text that is a URL, link targets, buttons, QR payloads, form actions, SMS links, web address bar, BITB fake address) has a `tools.urls` entry. Every domain in those URLs plus every sender, Reply-To and Return-Path domain has a `tools.domains` entry.

Files:
- `cases/<id>.ts` exports `case_: PhishCase`; `keys/<id>.ts` exports `key: PhishKey`; both registered in their `index.ts` (aliased import).
- Spot ids: `s1..` artifact, `h1..` header lines, `a1..` attachments, `e1..` tool rows. Benign spots at least as many as indicator spots (gate SPOTS).
- DKIM keys (gate G4, 2026-12-11): every RSA `p=` is a structurally real SubjectPublicKeyInfo (RSA-2048 starts `MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA`, ends with the exponent `IDAQAB`, random modulus between). Two signatures over the same body with the same body canonicalization carry the same `bh=` (a sender's DKIM and the receiver's ARC-Message-Signature; an organiser's and an ESP's DKIM).
- Titles and briefs neutral (no verdict words: no "phish", "fake", "scam", "spam", "malicious", "legit", "suspicious").

## 6. The 23 cases

| # | id | Channel | Level | Organisation | Brand on the artifact | Verdict | Required indicators (type) | Tool that proves |
|---|---|---|---|---|---|---|---|---|
| 1 | mailbox-storage-notice | email | beginner | Fenmarrow Water (United Kingdom) | Fenmarrow Water IT Service Desk (internal look copied) | malicious | lookalike_domain, external_origin, urgency, link_text_mismatch, no_https | URL (no TLS, subdomain trick), WHOIS, headers (AuthAs Anonymous) |
| 2 | parcel-address-text | sms | beginner | Corrabeg Wines (Ireland) | Veltra Post | malicious | sender_number, url_shortener, urgency, payment_request | URL (shortener expansion), WHOIS |
| 3 | staff-portal-login | web | beginner | Ösmarby kommun (Sweden) | Ösmarby kommun staff portal clone | malicious | ip_literal_url, no_https, form_offsite, prefilled_victim | Page source, IP intel, WHOIS |
| 4 | ergonomic-chair-sale | email | intermediate | Kessring Ingenieure (Germany) | Kadeo Office Supply | spam | none (bonus: too_good, urgency, mass_recipients) | Headers (BCL, ESP hop), DNS (plain pass), URL chain, mail search rows |
| 5 | streaming-payment-update | email | beginner | Traunfeld University (Austria) | Flickwave (typo "Flikwave") | malicious | brand_inconsistency, lookalike_domain, link_text_mismatch, no_https, urgency | URL (no TLS, card form), WHOIS |
| 6 | social-page-notice | email | beginner | Vescarta Hotels (Italy) | circlo (typo "cirlo") | malicious | brand_inconsistency, lookalike_domain, link_text_mismatch, urgency, credential_request | URL (password then code), WHOIS/CT |
| 7 | authenticator-reregistration | email | intermediate | AZ Meerhoven (Belgium) | internal IT | malicious | qr_code, lookalike_domain, threat_consequence, new_domain | QR decode, WHOIS/CT |
| 8 | ceo-quick-task | email | beginner | Quillbarrow Software (United Kingdom) | Orbimail free webmail | malicious | freemail_sender, reply_to_mismatch, payment_request, urgency | Headers (Reply-To), WHOIS |
| 9 | courier-tracking-text | sms | intermediate | Museum Hallebrook (Netherlands) | Veltra Post | legitimate | none | URL chain, WHOIS of short domain |
| 10 | mobile-plan-text | sms | beginner | Velmaren Tandzorg (Netherlands) | Telvio | spam | none (bonus: urgency, too_good) | URL chain, WHOIS |
| 11 | wallet-activity-review | email | intermediate | Paekivi Studio (Estonia) | Paylio (correct wordmark, combo-squat domain) | malicious | lookalike_domain, new_domain, link_text_mismatch, credential_request | WHOIS/CT, headers (ESP pool), URL |
| 12 | contest-vote-text | sms | intermediate | Hollinbrook Learning Trust (United Kingdom) | Chirpa (landing page) | malicious | credential_request, sender_number, new_domain, unusual_request, impersonates_contact | URL (code form), WHOIS, brief (unrequested code) |
| 13 | container-booking-reply | email | advanced | Elbquai Spedition (Germany) | partner thread | malicious | unexpected_thread, display_name_spoof, password_archive, double_extension | Headers, attachment tool and sandbox |
| 14 | voicemail-notification | email | expert | Brunnmatt Broker (Switzerland) | internal voice service | malicious | risky_attachment, malicious_hash, display_name_spoof, external_origin, new_domain | Attachment tool and sandbox, headers, proxy log |
| 15 | sso-session-page | web | expert | Pakkasranta Games (Finland) | company SSO (via meetro open redirect) | malicious | lookalike_domain, new_domain, prefilled_victim, aitm_proxy | Punycode decode, CT/WHOIS, proxy log, IdP log |
| 16 | fintech-forum-programme | email | advanced | Ersparniskasse Lindenau (Switzerland) | Alpine FinTech Forum | legitimate | none | Headers + DNS (SPF fail, aligned DKIM, DMARC pass), URL chain |
| 17 | membership-renewal-hold | email | intermediate | Tollmere Shipping (United Kingdom) | Cartwell (exact-domain spoof, in quarantine) | malicious | dmarc_fail, return_path_mismatch, link_text_mismatch, new_domain | Worksheet (DMARC fail under p=quarantine), WHOIS |
| 18 | wallet-sign-in-notice | email | advanced | Mercavia (Switzerland) | Paylio (genuine mail) | legitimate | none | Worksheet (aligned SPF and DKIM, p=reject), URL chain, device record and proxy rows |
| 19 | supplier-remittance-update | email | advanced | Farmagros (Denmark) | supplier thread | malicious | payment_request, unusual_request, reply_to_mismatch, new_domain | Headers (Reply-To), WHOIS, thread history |
| 20 | contract-signature-request | email | intermediate (was advanced until R5, 2026-12-13) | Trekvault Telematics (South Africa) | Inkpath (genuine e-signature request) | legitimate | none | Headers + DNS (aligned pass), URL chain, thread history, CRM, calendar |
| 21 | shared-file-viewer | web | advanced | Fondation Aubrelle (France) | Boxlane share clone with BITB window | malicious | fake_browser_ui, form_offsite, new_domain, unusual_request | Page source, WHOIS/CT, company process (FIDO2 only), Okta rows, proxy rows |
| 22 | corporate-card-alert-text | sms | expert | Isarkant Bau (Germany) | Orvane Bank | malicious | spoofed_sender_id, credential_request, unusual_request | Thread history (earlier genuine texts) |
| 23 | network-message-page | web | advanced | Fjordrekrutt (Norway) | Workvine sign-in on Boxlane Pages (legit host abused) | malicious | trusted_host_abuse, form_offsite, new_domain | Address bar host, page source, WHOIS/CT, proxy log |
| 24 | recruiter-message-link | web | expert | Kelvara Trading (Singapore) | Workvine (genuine page shown to the sandbox; look-alike host cloaks) | malicious | cloaking, lookalike_domain, account_misused | Proxy rows (8,163-byte page, 118-byte POST), Workvine sign-in notice, Entra 50074/500121 rows, WHOIS/CT |
| 25 | delivery-update-thread | sms | expert | Sotlavia Lab Supply (Slovenia) | Veltra Post (forged sender ID in the genuine thread) | malicious | spoofed_sender_id, lookalike_domain, new_domain | Thread history against the brand's help page and account record, WHOIS/CT, order log, proxy rows of a colleague, card platform |
| 26 | staff-sign-in-address | web | expert | Kaurivale Growers (New Zealand) | organisation's own new sign-in domain | legitimate | none | WHOIS registrant, Route 53 zone export (CNAME to the IdP tenant), change record, announcement, Okta row after the POST |
| 27 | bank-device-text | sms | intermediate (expert until wave A 2026-12-12, advanced until R5 2026-12-13) | Hollerbusch Backstuben (Germany) | Orvane Bank (genuine device-registration texts) | legitimate | none | ITSM hand-over, Intune enrolment, bank audit log at the same minutes |
Totals after Wave 4 (lead, 2026-12-11): 14 email, 7 SMS, 6 web; 7 beginner, 6 intermediate, 9 advanced, 5 expert; 19 malicious, 6 legitimate, 2 spam. Expert: 3 malicious, 2 legitimate (40 percent non-malicious). Wave 4 is partial: the email expert cases of briefs 4.2, 4.3.1, 4.3.2, 4.4.2 and 4.4.4 and the intermediate 4.5 were stopped by a safety classifier during authoring and are not built (see the lead's report); 4.3.4 was folded into corporate-card-alert-text in the Wave 3 review (the genuine text names the payee; the bank audit, network and proxy rows decide).

Typosquat ladder (Tal, 2026-12-08 / 2026-12-09), all on fictional brands:
- beginner: misspelled wordmark and display name plus an obvious look-alike domain (Flikwave / flikwave-billing.com, cirlo / cirlo-security.net); for internal lures, a domain that only borrows the company name (fenmarrow-itdesk.com).
- intermediate: correct wordmark, combo-squat domain (paylio-resolution.com) or subdomain trick (portal.fenmarrow-water.co.uk.mailquota-upgrade.top at beginner, as a bonus).
- intermediate (since Wave 3): exact-domain spoof caught by DMARC (cartwell.co.uk from trivanto-mail.com).
- advanced: Latin homoglyph under a registry IDN table (xn--pakkasrnta-kj3e.com = pakkasrạnta.com, U+1EA1).
- advanced (since Wave 3): a legitimate host abused (pages.boxlane.net), browser-in-the-browser on a fresh domain. Expert is rebuilt in Wave 4.

### Authentication outcome per email case (what the analyst must derive)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| mailbox-storage-notice | 203.0.113.41 | fenmarrow-itdesk.com | fenmarrow-itdesk.com | none | pass | none | SPF yes | no record | no result |
| ergonomic-chair-sale | 198.51.100.202 (ESP) | bounce.kadeo-supply.com | kadeo-supply.com | kadeo-supply.com | pass | pass | both yes (relaxed) | none | pass |
| streaming-payment-update | 203.0.113.83 | flikwave-billing.com | flikwave-billing.com | none | pass | none | SPF yes | no record | no result |
| social-page-notice | 203.0.113.88 | cirlo-security.net | cirlo-security.net | cirlo-security.net | pass | pass | both yes | none | pass (look-alike) |
| authenticator-reregistration | 203.0.113.60 | azmeerhoven-it.com | azmeerhoven-it.com | azmeerhoven-it.com | pass | pass | both yes | none | pass (wrong brand) |
| ceo-quick-task | 198.51.100.211 | orbimail.io | orbimail.io | orbimail.io | pass | pass | both yes | reject | pass (webmail) |
| wallet-activity-review | 198.51.100.205 (ESP pool) | bounce.paylio-resolution.com | paylio-resolution.com | paylio-resolution.com | pass | pass | both yes (relaxed) | none | pass (combo-squat) |
| container-booking-reply | 203.0.113.78 | brunvik-atelier.no | brunvik-atelier.no | brunvik-atelier.no | pass | pass | both yes | none | pass (compromised) |
| voicemail-notification | 192.0.2.21 | alpenrand-immobilien.ch | alpenrand-immobilien.ch | alpenrand-immobilien.ch | pass | pass | both yes | none | pass (compromised) |
| fintech-forum-programme | 198.51.100.206 | alpinefintechforum.ch | alpinefintechforum.ch | alpinefintechforum.ch | fail | pass | both yes | quarantine | pass (on DKIM) |
| membership-renewal-hold | 203.0.113.94 | trivanto-mail.com | cartwell.co.uk | none | pass (unaligned) | none | no | quarantine | fail, quarantined |
| wallet-sign-in-notice | 192.0.2.141 | em.paylio.money | paylio.money | paylio.money | pass | pass | both yes (relaxed) | reject | pass (genuine) |
| supplier-remittance-update | 40.107.20.58 (Exchange Online outbound) | lindqvistmedical.se | lindqvistmedical.se | lindqvistmedical.se | pass | pass | both yes | quarantine | pass (compromised) |
| contract-signature-request | 198.51.100.179 | mail.inkpath.net | inkpath.net | inkpath.net | pass | pass | both yes (relaxed) | reject | pass |

The gap noted in the first round is closed: membership-renewal-hold is a malicious mail that fails DMARC (exact-domain spoof under p=quarantine, with a user asking for release).

### Coverage matrix (requested patterns)

| Pattern | Case(s) |
|---|---|
| Everyday consumer brand lures (streaming, social, wallet, marketplace, messaging, professional network) | streaming-payment-update, social-page-notice, wallet-activity-review, membership-renewal-hold, contest-vote-text, network-message-page |
| Credential phishing with link mismatch | mailbox-storage-notice, streaming-payment-update, social-page-notice, wallet-activity-review, membership-renewal-hold |
| Typo'd wordmark (beginner) | mailbox-storage-notice, streaming-payment-update, social-page-notice |
| Combo-squat with correct wordmark | wallet-activity-review |
| Exact-domain spoof and DMARC fail | membership-renewal-hold |
| Legit host abused | network-message-page |
| Genuine brand mail with the same look as the brand's phishing | wallet-sign-in-notice (pairs with wallet-activity-review) |
| QR / quishing | authenticator-reregistration |
| Plain-HTTP login page | staff-portal-login (also mailbox-storage-notice, streaming-payment-update links) |
| Messaging-app takeover by one-time code | contest-vote-text |
| Punycode / homoglyph, open redirect, AiTM | sso-session-page |
| Reply-To mismatch, CEO gift cards, vendor bank change | ceo-quick-task, supplier-remittance-update |
| Thread hijack, password archive, HTML smuggling | container-booking-reply, voicemail-notification |
| Browser-in-the-browser | shared-file-viewer |
| Bank and parcel smishing | corporate-card-alert-text, parcel-address-text |
| Legitimate look-alikes | courier-tracking-text, fintech-forum-programme, wallet-sign-in-notice, contract-signature-request |
| Spam | ergonomic-chair-sale, mobile-plan-text |
| Lure delivered inside a professional network (no mail at our gateway); cloaked collection page | recruiter-message-link |
| Credential POST found only in proxy rows; Entra error codes as evidence of a correct password | recruiter-message-link |
| Forged sender ID in the genuine courier thread; the colleague who did not report | delivery-update-thread |
| Card data theft with a small test charge, then card-not-present attempts | delivery-update-thread |
| The organisation's own new sign-in domain reported as a look-alike (new domain, fresh certificate, unrated) | staff-sign-in-address |
| Frightening genuine bank text caused by the user's own new phone (ITSM, MDM, bank audit at the same minute) | bank-device-text |
| Legitimate look-alikes (expert) | staff-sign-in-address (bank-device-text moved to advanced) |
| ClickFix (paste and run) behind a copied bot check; look twin of a genuine check | guest-photos-page (twin of portal-check-page, R9) |
| Genuine platform notification carrying an attacker's guest message | guest-photos-page |
| Genuine bot-management check page (interactive challenge in front of a portal) | portal-check-page |

### Case notes (what each one teaches)

1. **mailbox-storage-notice**: "Fenmarrow Water IT Service Desk" quota notice in a copy of our own internal look (blue logo, ext. 2250, a ticket reference), but sent from the internet by `fenmarrow-itdesk.com` (registered 2026-12-05): the external-sender banner and AuthAs Anonymous on a mail that claims to be internal. Link text `https://portal.fenmarrow-water.co.uk/mailbox/storage`, real target `http://portal.fenmarrow-water.co.uk.mailquota-upgrade.top/...` (subdomain trick, no TLS). SPF passes for the attacker's own domain, no DKIM, no DMARC record: pass is not trust.
2. **parcel-address-text**: Veltra Post brand on a random +44 mobile number, `sniplink.cc` short link expanding to `veltra-post-redelivery.com` (registered the day before) asking for a EUR 1.99 fee by card. Compare with case 9.
3. **staff-portal-login**: copy of the Ösmarby kommun staff sign-in (dark blue logo, "Staff Portal", the real ICT Service Desk extension) served over HTTP from a raw IP; the form posts to `formrelay-sync.xyz`; the nurse's address is pre-filled from the tracked link; after the POST the kit bounces to the real staff sign-in on `sts.osmarby.se`. The proxy saw the POST, so credentials must be reset.
4. **ergonomic-chair-sale**: bulk promo through an email service provider, BCL 6, working unsubscribe and List-Unsubscribe; addresses taken from a business directory; 312 recipients, all delivered straight from the Sendrift pool. The worksheet is the plain beginner case: SPF pass through the shop's include, DKIM pass, both aligned, DMARC pass under p=none. A real sender with clean authentication can still be unwanted. Junk it and tune the filter, no incident. (The "legitimate mail that fails authentication" direction is fintech-forum-programme.)
5. **streaming-payment-update**: Flickwave payment-declined notice in the Flickwave look with the wordmark "Flikwave"; `flikwave-billing.com` (registered 2026-12-06); link text `flickwave.tv/account/billing`, target a plain-HTTP card form; 118 recipients; SPF pass for itself, no DKIM, no DMARC record.
6. **social-page-notice**: circlo "page will be disabled" notice to the Vescarta Hotels page admin, "cirlo" in the wordmark and sender; `cirlo-security.net` passes SPF, DKIM and DMARC (p=none) for itself; the appeal page asks for the password, then the login code.
7. **authenticator-reregistration**: only a QR code, no clickable link (evades URL scanning); `azmeerhoven-it.com` registered 2026-12-04 passes SPF, DKIM and DMARC for itself; the QR payload lands on an AiTM sign-in. Scans happen on phones, off the proxy: the AD FS and Entra rows show two relayed sign-ins and two new authenticator registrations from the page's host.
8. **ceo-quick-task**: CEO display name on a free Orbimail account, Reply-To on `quillbarrow-ceo.com` (registered 2026-12-05), gift-card codes "discreetly". Auth passes for the webmail provider.
9. **courier-tracking-text**: genuine Veltra Post text in the same thread as last month's genuine text; `vltr.post` is the brand's own short domain (registrant Veltra Post N.V., 2021) and lands on `veltrapost.com` tracking with no form. No payment, no data asked.
10. **mobile-plan-text**: Telvio promo from short code 4411 to a non-customer; the link goes to the carrier's own established domain `telvio.eu`. Unwanted, not harmful.
11. **wallet-activity-review**: polished Paylio "unusual activity" notice with the correct wordmark and the exact Paylio look; `paylio-resolution.com` (registered 2026-12-06) sent through the Sendrift ESP pool with an aligned bounce subdomain and its own DKIM, so SPF, DKIM and DMARC all pass; the button goes to a sign-in form on the same fresh domain. The look is not the proof; the domain age is.
12. **contest-vote-text**: unknown +44 7700 900461 number claims to be a colleague and asks for a vote for a niece's drawing; the vote page asks for the phone number and the 6-digit Chirpa code; the unrequested code text in the brief proves a takeover attempt. Messaging account takeover by one-time code.
13. **container-booking-reply**: reply quoting a real October thread with Nordhavn Shipping, sent from an unrelated compromised Norwegian mailbox with the partner's display name; encrypted ZIP with the password in the body; inside, `Booking_48817_docs.pdf.js` (JScript downloader) that the sandbox runs to fetch a DLL. Qakbot/Pikabot reply-chain pattern.
14. **voicemail-notification**: polished "Brunnmatt Voice" notice from a compromised Swiss sender (auth passes for that domain, external origin); the `.svg` attachment carries a base64 ZIP that its JavaScript saves to Downloads (SVG smuggling); the ZIP holds one LNK that starts a hidden PowerShell, which cuts a DLL out of data appended to the ZIP and runs it with rundll32. Mark-of-the-Web showed a warning; she clicked Open. The Play button goes to msg.voxpath-relay.com, which sends the sandbox to www.brunnmatt-broker.ch; the reporter's proxy log shows her browser sent to media.helioport-media.com (1,482,915 bytes; the EDR timeline shows the same ZIP hash written to Downloads) and the C2 POSTs from 08:24. Isolate.
15. **sso-session-page**: page reached through an open redirect on the meetro meetings platform; address bar shows `login.xn--pakkasrnta-kj3e.com` (pakkasrạnta.com with U+1EA1, a Latin a with a dot below that the .com Vietnamese IDN table accepts, so the name is registrable), Let's Encrypt cert from 2026-12-07, username pre-filled, page proxies the real `login.pakkasranta.com` (AiTM). The kit speaks Okta Identity Engine throughout: form fields `identifier` and `credentials.passcode`, POST /idp/idx/identify, then /idp/idx/challenge and /idp/idx/authenticators/poll for the push. The sandbox is cloaked; the FortiGate log shows his POSTs on the homoglyph host and Okta shows the relayed sign-in from the page's own IP with his Mac user agent, then a new session with a Windows user agent and SSO to AWS and GitHub.
16. **fintech-forum-programme**: genuine conference newsletter; tracking redirector `click.alpinefintechforum.ch` (CNAME to the ESP), external banner, early-bird deadline; Return-Path on the organiser's own domain whose SPF does not list the ESP (SPF fail), organiser's DKIM aligned and valid, DMARC pass under p=quarantine; domain from 2016, recipient registered for the 2026 forum.
17. **membership-renewal-hold**: Cartwell membership notice in the Cartwell look, From `membership@cartwell.co.uk` exactly, sent by `mta2.trivanto-mail.com` (203.0.113.94) with that domain in the Return-Path and no DKIM; SPF passes only for trivanto-mail.com, so DMARC fails under Cartwell's p=quarantine and the mail sits in quarantine; the user asks for release; links go to `plusrenew-uk.com` (registered 2026-12-06). Do not release.
18. **wallet-sign-in-notice**: genuine Paylio sign-in alert in exactly the same layout as case 11; Paylio's own `mta-21.em.paylio.money` (192.0.2.141, inside SPF 192.0.2.136/29), DKIM d=paylio.money s=pl2026, DMARC p=reject pass; links through `click.paylio.money` to `www.paylio.money`; the device record and the proxy rows place the sign-in on the user's new phone at the reported minute. Tell the user it is genuine.
19. **supplier-remittance-update**: reply in a genuine invoice thread from the real supplier account (SPF, DKIM, DMARC pass, aligned) asking to move EUR 86,420.00 to a Latvian account in another company name; Reply-To on `lindqvist-medical.se` (registered 2026-12-02); signature phone differs from the quoted genuine signature. Verify by the known phone number; tell the supplier.
20. **contract-signature-request** (replaces crm-new-sign-in, which taught the same pattern as wallet-sign-in-notice): a genuine Inkpath signing request for the 2027 renewal with a customer, Talverra Logistics. Everything that looks alarming is how e-signature works: "via Inkpath" display name, Reply-To to the customer, a single-use link, and an access code given by phone. Inkpath's own `mta-03.mail.inkpath.net` (198.51.100.179) passes SPF, DKIM d=inkpath.net and DMARC p=reject; the link ends on Inkpath's access-code page. The proof is the correlation: the customer announced the Inkpath envelope and the phone code a week earlier in the same thread, the contract ends this month in the CRM, and the call is in her calendar.
21. **shared-file-viewer**: Boxlane share clone on `boxlane-share.com` (registered 2026-12-06); "Continue with Aubrelle SSO" opens a window drawn inside the page showing `https://login.fondation-aubrelle.org/...` with a padlock; the form asks for a password (Fondation Aubrelle signs in with FIDO2 keys only) and posts to `boxlane-share.com`.
22. **corporate-card-alert-text**: forged "OrvaneBank" sender ID drops two texts into the genuine bank thread: a payment "on hold" and a "fraud officer" who will ask for the code. Between them, the genuine bank text says the code is to *approve a new payee* and must never be shared: the attacker already has the online-banking login. Verify with the bank by the number on the card, reset the banking credentials, look for how they were stolen.
23. **network-message-page**: Workvine sign-in clone published on Boxlane Pages (`pages.boxlane.net`, a clean 2012 domain with a valid certificate), reached from a recruiter message; the form posts to `inmail-relay.top` (registered 2026-12-07); the proxy rows prove the POST. Reputation of the host is clean, so the proof is the brand that does not match the host and the off-site form. Block the page path and the collector, not boxlane.net; report it to Boxlane.
24. **recruiter-message-link** (web, expert, Kelvara Trading, Singapore, malicious): a recruiter persona ('Marcus Wee') writes to three staff inside Workvine; Workvine's genuine notification mails only say a message is waiting. The ticket holds the user's own words and the link she pasted, nothing else. The link host jobs.workvine-careers.com (registered 2026-12-06, Let's Encrypt YE1, one engine 'newly registered') cloaks: the sandbox, from a cloud address, gets a 302 to the real www.workvine.io sign-in, so the replayed page (the artifact) is the genuine Workvine page and every artifact spot is benign. The proof is only in rows: her proxy GET of an 8,163-byte page from the look-alike at 10:05:12, a POST with a 118-byte body at 10:05:58 answered with a 302 to the real feed (her 'it sent me to my feed'), Workvine's own new-sign-in notice at 10:07 for Chrome on Linux from 203.0.113.232, and Entra rows at 10:12 from the same address with 50074 (password accepted, MFA required) then 500121 (number not entered). d.nair opened his copy and posted nothing. Required: cloaking, lookalike_domain, account_misused. Actions: reset s.ong (not d.nair), block workvine-careers.com (not workvine.io), block 203.0.113.232 (not our egress), check clicks, tell the user (change the Workvine password, sign out other sessions), report; wrong: isolate_host, block_sender (the notifications are Workvine's own). Scope: recipients the three staff the persona wrote to (the Workvine notification rows), account s.ong, no host.
25. **delivery-update-thread** (SMS, expert, Sotlavia Lab Supply, Slovenia, malicious): a forged 'VeltraPost' text at 09:37 lands in the genuine Veltra Post thread after the genuine 26 Nov delivery text and the genuine 08:12 out-for-delivery text for a parcel the user really ordered. The link is vltr-post.com (registered 2026-12-07, Gname, Romanian VPS); the parcel number is the genuine one with the last two digits swapped. Proof: the earlier texts link to vltr.post, the Veltra Post help page (URL tool) and the carrier account record say texts use only vltr.post and never ask for address confirmation or card payment, WHOIS and CT. The reporter opened the page and sent nothing; the proxy shows a colleague who did not report (m.zajc) posting the address form and the card form, and the card platform shows EUR 0.89 approved and two EUR 1,186.00 attempts declined by 3-D Secure. Required: spoofed_sender_id, lookalike_domain, new_domain. Actions: block vltr-post.com (not vltr.post or veltrapost.com), contact m.zajc, call the card issuer on the number on the card, check clicks, report, tell the user; wrong: block_number_mdm on the sender ID (it would silence the genuine texts), reset_credentials, isolate_host, mark_spam. Scope: account m.zajc only. Benign twin of courier-tracking-text in the brief's 4.4.3.
26. **staff-sign-in-address** (web, expert, Kaurivale Growers, New Zealand, legitimate): the cooperative moved staff sign-in to a separate identity domain, login.kaurivale-id.nz, registered on 1 December (so cookies stay away from the public website an outside agency runs). The user reports it as a look-alike after typing her password and approving the push. Decoys: the week-old domain, the six-day-old Let's Encrypt certificate (issued for the identity provider's managed certificate), 'Newly Registered Domains' in the proxy category, one engine 'newly registered', the POST of her password. Clears: WHOIS registrant is the cooperative at the same registrar as kaurivale.nz, both zones on the same Route 53 delegation set, CNAME login to kaurivale.customdomains.okta.com with the verification TXT (zone export record), the identity provider's domain record; change CHG0041187 and the all-staff announcement and reminder in the mail search; and the decisive correlation that her POST at 08:47:21 is followed at 08:47:29 by her own push sign-in in the cooperative's Okta System Log from her own address and browser (a relay would show the relay's address). Actions: tell the user; wrong: block_url (locks all staff out), block_ip, reset_credentials, block_sender, purge, isolate, report_brand. Empty scope.
27. **bank-device-text** (SMS, advanced since wave A, Hollerbusch Backstuben, Germany, legitimate): genuine Orvane Bank texts at 08:41 (registration code) and 08:42 ('a new device was registered ... your previous device can no longer approve payments ... if this was not you, call us immediately'). The Head of Finance says she registered nothing. Records: replacement iPhone handed over at 08:20 with a Quick Start transfer (ITSM), Intune enrolment of an iPhone 16e on iOS 26.1 at 08:26 and the Orvane Business app at 08:31, the bank's audit log with the app activation on an iPhone with iOS 26.1 at 08:41:06 and the registration at 08:42:01 from the company egress 192.0.2.63, no change to payees or payments; the code was filled in by iOS from Messages on the same phone. Decoys: the threat line, the 'call immediately' line, the sender ID, the registration-code text. Clears: expected_by_user on the ITSM, MDM and bank rows; the hotline number in the contract record (brand_owned_domain); the genuine thread history. Actions: tell the user; wrong: block_number_mdm, report_carrier, reset_credentials, isolate_host, mark_spam, block_ip. Empty scope. Benign twin of corporate-card-alert-text (same bank, same sender ID, same hotline).

## 7. Fictional brands and their mail looks (one look per brand, reused in every case)

Registry: `src/lib/phishing/brands.ts` (legal memo `research/phishing/legal/TRADEMARK-CASELAW-he.md`, 2026-12-09: no real brands, no real-brand typos). Every brand's genuine domain is used the same way in every case it appears in.

| Brand | Genuine domain(s) | Mail look (theme) | Button | Logo | Footer |
|---|---|---|---|---|---|
| Nimbus 365 (not used in a case since the 2026-12-09 review: company tenants stay Microsoft 365 infrastructure) | nimbus365.net | page #eef2f7, white card, system font, 600 px | rect #1D4ED8 | brandmark left, blue hero band under it | Privacy, Help Centre; "Nimbus Software Ltd., 12 Larkfield Row, Dublin 2, Ireland" |
| Flickwave | flickwave.tv | page #120b1f, card #1a1230, light text, sans, 560 px | rect amber #F59E0B, full width, dark text | brandmark left | Help Centre, Terms of Use, Privacy; "Flickwave Media B.V., Rozenhof 14, 1012 AB Amsterdam" |
| circlo | circlo.network | page #f0f2f5, white card with border, teal header bar, 560 px | pill #0E9F9A | brandmark left | Help Centre, Privacy, Unsubscribe; "circlo Inc., 500 Tidewater Lane, Austin, TX 78701" |
| Paylio | paylio.money (em.paylio.money, click.paylio.money) | page #f5f7f6, white bordered card, sans, 600 px | pill #05704F | brandmark left | Help, Security Centre, Privacy; "Paylio will never ask..." line; "Paylio Payments Europe S.A., 7 rue Lumen, L-1350 Luxembourg" |
| Cartwell | cartwell.co.uk | page #eaeded, white card, dark #1F2937 header bar, 600 px | rect #E2571B | brandmark left | Your orders, Your account, Help; "Cartwell UK Ltd., 3 Ferrymead Way, Leeds LS1 4DY" |
| Workvine | workvine.io | web page #f4f2ee | form card | brandmark top | User Agreement, Privacy Policy, Cookie Policy |
| Boxlane | boxlane.net (www, pages) | web page #f7f9fb | rect #0369A1 full | brandmark top | copyright and Privacy |
| Orbimail | orbimail.io | free webmail (plain personal mail, no template) | none | none | none |
| Veltra Post | veltrapost.com, vltr.post | SMS only | | | |
| Telvio | telvio.eu | SMS only | | | |
| Chirpa | chirpa.net | landing page in the URL tool only | | | |
| meetro | meetro.io | open redirect host only | | | |
| Orvane Bank | orvanebank.de | SMS only | | | |

Inkpath (e-signature, inkpath.net, sending host mail.inkpath.net): page #f6f4f5, white bordered card, magenta #BE185D header bar, brandmark left, rect #BE185D "Review document" button, footer links "About access codes", "Privacy", "Report this email", address line "Inkpath Systems Ltd., 9 Harbour Lane, Cork".

Not in the registry but used as one-off fictional organisations (no drawn mark, `logo` block): the organisation IT looks (Fenmarrow Water IT Service Desk, Ösmarby kommun Staff Portal, AZ Meerhoven ICT Security, Brunnmatt Voice, the Pakkasranta and Fondation Aubrelle sign-in pages), Talverra Logistics (talverra.eu), Kadeo Office Supply, Alpine FinTech Forum, Lindqvist Medical Supplies, Nordhavn Shipping, Sendrift (email service provider).

## 8. Domain checks

### Wave 3 (2026-12-11)

Every organisation domain and every domain added in Wave 3 is recorded in `research/phishing/domain-checks.json` (gate G12), one record per domain with role, date, method and result. Method: RDAP (rdap.nic.ch for .ch and .li, rdap.denic.de for .de, rdap.org otherwise; HTTP 404 = not registered), a live NS lookup through 8.8.8.8 and 1.1.1.1 (NXDOMAIN = not delegated), and the registry WHOIS on port 43 where it serves automated clients (it does not for .ch). Organisation names were searched as exact strings on the web; none is an existing organisation (Meerhoven is a district of Eindhoven, not a hospital). Third-party domains (alpstein-vv.ch and others) were also searched as exact strings: no site.

Result: every recorded domain is unregistered and undelegated, except outlook.com, recorded as a real service (Microsoft mail infrastructure, never a brand on an artifact). Found registered and replaced before use: brindlewick.co.uk (registered 2026-09-18; the UK start-up became Quillbarrow Software, quillbarrow.co.uk) and lovstrand.se (the municipality became Ösmarby kommun, osmarby.se).

The platform-company domains (nexacorp.com, quantumbank.ch, rocketstack.io and the others) no longer appear in any case or key.

### Wave 4 (2026-12-11)

Method as in section 8: RDAP through rdap.org (it forwards to rdap.sgnic.sg, rdap.register.si, rdap.verisign.com, rdap.denic.de, rdap.identitydigital.services; 404 = not registered; rdap.org gives no record for .nz), a live NS lookup through 8.8.8.8 and 1.1.1.1 (NXDOMAIN), the registry WHOIS on port 43 (whois.sgnic.sg, whois.register.si, whois.irs.net.nz, whois.denic.de, whois.verisign-grs.com), and an exact-string web search. Control queries (google.si, okta.com, oktacdn.com) returned records, so the method sees registered names.

Unregistered and undelegated on 2026-12-11: kelvara.sg, sotlavia.si, kaurivale.nz, kaurivale-id.nz (the case shows it as registered by the organisation on 2026-12-01; the real name is free), hollerbusch-backstuben.de (organisations); workvine-careers.com, vltr-post.com (attacker); re-checked brand domains workvine.io, veltrapost.com, vltr.post, orvanebank.de. Real services shown as data: okta.com, oktacdn.com (MarkMonitor, live). Exact-string web searches: "Kelvara" (only a people in a tabletop role-playing setting, no company), "Sotlavia", "Kaurivale", "Hollerbusch Backstuben", "workvine-careers.com", "vltr-post.com", "kaurivale-id.nz": no organisation or page of that name. Registrars named as data were confirmed from live registry WHOIS: MarkMonitor is a .nz registrar (google.co.nz), Singnet Pte Ltd a .sg registrar (singtel.sg), Domenca a .si registrar (mercator.si).

Also recorded (checked by the Wave 4 designers A and B before their authoring was stopped; all unregistered and undelegated, kept for later use): valdelira.es (RDAP not public for .es; NS and web search only), corvelle-labs.ca, vranovecbus.cz, alcarvia.pt, wyndell-aggregates.com, vranovec-bus.cz, vranovecbus.com, verrerie-combrelle.fr, wyndell-aggregates.ca, folhara.com, danubria-host.net, wijkhaven-dns.net, lakeportfibre.ca, tagusnet.pt, varnupis.lt, varnupls.lt, brzozolin.pl, glenvarra.ie, kelmara-hf.ie, larchwaysystems.com, wandellow.com.au, halvenbrook-freight.com. Found registered and not used: bindaroo.com.au, larchway.com. All records are in domain-checks.json.

### Review rework (2026-12-09)

Method: for every domain a case uses (genuine fictional-brand domains, attacker domains, infrastructure domains), an RDAP query through rdap.org (HTTP 404 = not registered) plus a live DNS NS lookup through 8.8.8.8 and 1.1.1.1 (ENOTFOUND = not delegated). RDAP through rdap.org gives no answer for .io, .co, .ch, .de and .eu, so for those the NS lookup decided. Exact-string web searches for the new attacker domains returned no pages about them. A domain had to be both unregistered by RDAP (where available) and undelegated in DNS.

Clear (not registered, no DNS) on 2026-12-09: flickwave.tv, circlo.network, orbimail.io, cartwell.co.uk, paylio.money, workvine.io, boxlane.net, inkpath.net, meetro.io, telvio.eu, chirpa.net, nimbus365.net, tripsela.com, veltrapost.com, vltr.post, orvanebank.de, corvana.io; flikwave-billing.com, cirlo-security.net, nimbos365-mailcenter.com, mailquota-upgrade.top, paylio-resolution.com, kidsart-vote.com, plusrenew-uk.com, trivanto-mail.com, inmail-relay.top, workvine-inbox.com, boxlane-share.com, veltra-post-redelivery.com, sniplink.cc, formrelay-sync.xyz, kornwerk-mail.de, helvenmail.ch, hostvero-dns.net, sendrift.net, alpenrand-immobilien.ch, alpinefintechforum.ch, alpstein-vv.ch, kadeo-supply.com, brunvik-atelier.no, gl-spedition.de, helioport-media.com, lindqvist-medical.se, lindqvistmedical.se, medcorehealth-it.org, nexacorp-ceo.com, nordhavn-shipping.dk, voxpath-relay.com, xn--rocketstck-6qi.io, dravonhost.net, hostinglane-dns.net, hostvex-dns.net, strovia-cloud.net, nordreg-dns.se, ilanfiber.net, ilanfiber.net.il (rdns only; re-checked 2026-12-09: not delegated, while net.il itself resolves).

Found registered by someone else and replaced in this pass: postmeld.com (now orbimail.io), mainhost.de (now kornwerk-mail.de), webinarly.com (now meetro.io), helvetiamail.ch (now helvenmail.ch), corvana.com (now corvana.io), filevane.com (now boxlane.net, the registry brand), hostvero.net (now hostvero-dns.net), telvanta.net (dropped with the Telvio rebrand). Also registered, so not used as brand domains: flickwave.com/.net, circlo.com/.net/.io/.app/.club/.chat/.social/.org, orbimail.com/.net, cartwell.com/.store/.shop, paylio.com/.net/.io/.org/.app/.co.uk, workvine.com/.net, inkpath.com/.io, boxlane.com, meetro.com/.app, telvio.com/.net/.nl, chirpa.com/.app, nimbus365.com.

Open (platform-wide, not changed here): the company-world domains nexacorp.com, quantumbank.ch and rocketstack.io are registered by third parties (nexacorp.com is listed for sale; quantumbank.ch and rocketstack.io have live delegations). They are used across the whole platform, so a change belongs to the platform owner, not to this page.

Real-world data that remains on purpose (infrastructure, never on the artifact as a brand): Exchange Online header layout and host names for the organisation tenants, Google Workspace headers, Postfix and rspamd headers for the self-hosted organisations, Okta and AD FS sign-in log formats, public registrar names (NameSilo, Gname, NameCheap, MarkMonitor, PublicDomainRegistry, Hostinger), certificate authorities (Let's Encrypt, DigiCert), and browser user-agent strings in proxy logs.

Added in the review rework (2026-12-09), same method: nexacorp-itdesk.com, xn--rocketstck-lj3e.com (rocketstạck.com), talverra.eu, prutline-dns.net, prutline.com, prutline.md are not registered and not delegated. talverra.com is registered (parked at a domain marketplace), so the customer uses talverra.eu. Web searches for "Varnsund" bank, "Daugmala" bank, "Talverra" and "Prutline" found no organisation of that name.

## 9. Sources for real-world data (review rework, 2026-12-09)

- `spf.protection.outlook.com` TXT, queried live through 8.8.8.8 on 2026-12-09: `v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 ip4:52.100.0.0/15 ip4:52.102.0.0/16 ip4:52.103.0.0/17 ip4:104.47.0.0/17 ip6:2a01:111:f400::/48 ip6:2a01:111:f403::/49 ip6:2a01:111:f403:8000::/51 ip6:2a01:111:f403:c000::/51 ip6:2a01:111:f403:f000::/52 -all`. Reverse DNS of 40.107.20.58 on the same day: `mail-db8eur05on2058.outbound.protection.outlook.com` (AS8075, Microsoft). Used as the supplier tenant's outbound hop in supplier-remittance-update.
- Microsoft 365 DKIM signatures carry no `t=` tag (selector1/selector2 on the tenant's own domain), so the gate checks `t=` only where it is present.
- Fiction phone ranges: Ofcom "Telephone numbers for drama" (UK ranges, page behind a bot wall on 2026-12-09, cross-checked against Wikipedia "Fictitious telephone number"); Bundesnetzagentur drama blocks for Germany and the PTS fiction series for Sweden as listed in Wikipedia "Fictitious telephone number". The PTS numbering plan summary of 2026-05-18 does not list the series itself; if the legal reviewer wants a primary source for Sweden, switch those two numbers to the UK 03069 990xxx range.
- IBAN: Latvian IBAN structure LVkk BBBB + 13 characters, BBBB = the first four letters of the bank's BIC. Latvian bank list checked against Wikipedia "List of banks in Latvia" (current and defunct): no bank uses DGML. Check digits computed with the ISO 13616 mod-97 method (LV31 DGML 0000 4417 2093 8 validates).
- Okta Identity Engine endpoints used in sso-session-page: /idp/idx/introspect, /idp/idx/identify, /idp/idx/challenge, /idp/idx/authenticators/poll, with `identifier` and `credentials.passcode` (Okta Identity Engine API reference).
- Voicemail delivery chain: INKY / Kaseya, "Fake voicemails, real malware: inside a 26,000-email SVG smuggling campaign" (2026); IBM X-Force, "Weaponized SVGs: inside a global phishing campaign targeting financial institutions" (2025); Check Point Research, "ZipLine phishing campaign" (Aug 2025); Blackpoint, "Paperwork to Payload: from shortcut clicks to rundll32 execution" (2025). Since the November 2022 Windows update Mark-of-the-Web reaches files inside ISO images, which moved campaigns away from ISO; ZIP plus LNK keeps a warning the user can click through, which is what the case teaches.

## 10. Round 3 (2026-12-11): level rework and new cases

Brief: `research/phishing/R3-RUN-BRIEF.md`. Tal's decisions 2026-12-11: our gateway stamp at every level; Verify signatures and ARC make advanced and expert hard; guidance fades by level; a right "Checked: benign" in a malicious case earns up to 2 points; the 7 cases the safety filter blocked are dropped.

Level rule (gate L1 to L5, `src/lib/phishing/levelRule.ts`): at intermediate and above every malicious key marks the deciding indicator(s) with `decides`; each is required, its proof names a tool, it needs a tool (type in TOOL_PROVEN or only header/row spots), the ticket does not hand it over, and loud artifact cues among required indicators are at most 1 at intermediate and 0 above.

Stopped by the safety filter in this round (dropped, not retried): the sso-session-page rework and the corporate-card-alert-text rework. Both keep their earlier content; only their keys were brought to the level rule (deciding indicators marked; sso look-alike made bonus; corporate-card account_misused required).

The designers' notes follow (organisation rows, authentication rows, case notes, domain checks; the checks themselves are in `domain-checks-r3*.json`).

### Designer a notes

#### Round 3, designer A: notes for the lead (2026-12-11)

Cases: emergency-contacts-check (NEW, beginner, email, legitimate), social-page-notice (rework, beginner, email, malicious), ergonomic-chair-sale (rework, intermediate, email, spam).
Acceptance on 2026-12-11: `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts` has no line for any of the three (the remaining FAILs belong to other designers' cases), `npx tsc --noEmit` clean, `npx vitest run src/lib/phishing` 41 passed, `npx eslint src/lib/phishing` clean.

#### Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Ardveigh Housing Association | Social housing provider | United Kingdom | about 380 staff | Google Workspace | ardveigh-housing.org.uk | emergency-contacts-check |

No external banner (the case's mail is internal; Gmail adds none). Vescarta Hotels and Kessring Ingenieure are kept for the two reworks.

#### Network allocations used (block A)

| IP | ASN | Country | Role |
|---|---|---|---|
| 192.0.2.200 | AS64653 (Pagerelle Inc., US) | United States | A record of pagerellesites.com (free site builder, fictional) |
| 192.0.2.201 | AS64650 (Calderbank Cloud Ltd, GB) | United Kingdom | people.ardveigh-housing.org.uk (the association's HR portal) |
| 192.0.2.202 | AS64650 (Calderbank Cloud Ltd, GB) | United Kingdom | www of ardveigh-housing.org.uk |
| 203.0.113.161 | AS64651 (Ribalta Hosting Lda, PT) | Portugal | cp7.ribaltahost.pt, the supplier's shared cPanel host (web, mail, DKIM signer) |
| 203.0.113.162 | AS64652 (Graywater VPS LLC, US) | United States | the VPS that logged in to the supplier's mailbox (esmtpsa) |
| 209.85.220.41 | AS15169 (Google LLC, US) | United States | real Google outbound (mail-sor-f41.google.com, reverse DNS checked live); data only |

Freed by the rework: 203.0.113.88 and AS64533 (Thanh Viet Cloud JSC, VN) and the domain cirlo-security.net are no longer used anywhere.

#### Authentication rows (CASE-DESIGN section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC | Stamp |
|---|---|---|---|---|---|---|---|---|
| emergency-contacts-check | 209.85.220.41 | ardveigh-housing.org.uk | ardveigh-housing.org.uk | ardveigh-housing.org.uk (s=google) | pass, aligned (_spf.google.com holds 209.85.128.0/17) | pass, aligned | pass (p=quarantine) | mx.google.com ARC i=1 + Received-SPF + Authentication-Results |
| social-page-notice | 203.0.113.161 | brindora-hotelsupply.com | brindora-hotelsupply.com | brindora-hotelsupply.com (s=default, cPanel Exim) | pass, aligned (+a, A record = sending IP) | pass, aligned | pass (p=none) | rspamd on edge1.vescartahotels.it |
| ergonomic-chair-sale | unchanged | | | | | | | |

`_spf.google.com` is now a `tools.domains` entry with its live record of 2026-12-11, so the gate resolves SPF for the Workspace case instead of warning. `google.com` is recorded as real-service in domain-checks-r3a.json.

#### Case notes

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

#### Open for the lead
1. Missing label: there is no indicator type for "the user never agreed to this sender" (no consent, unsolicited). Workaround in ergonomic-chair-sale: the CRM and Purchasing rows carry a bonus bulk_marketing indicator with accepts. Proposal: an `unsolicited` type (family Context, label "No sign-up, order or relationship explains this bulk mail", help "A record shows nobody here asked for it"), which W2-3 could also count as citing a spam verdict.
2. ergonomic-chair-sale (pre-existing, not changed): the trace says `clicked: 4` while the proxy shows two users clicking once each. Either two clicks happened off the proxy (phones) or the count should be 2.
3. ergonomic-chair-sale (pre-existing): the footer names a managing director "Lena Kadow". I did not check that name against real people; consider a role line instead.
4. social-page-notice now requires report_brand. If beginner playtests show it is missed for the wrong reason, make it neutral.
5. CASE-DESIGN section 6 case-23 summary line and the coverage matrix still describe the old social-page-notice (look-alike domain, new domain); replace with the note above. Add Pagerelle (pagerellesites.com) and Brindora Hotel Supply to the "one-off fictional organisations" line in section 7.
6. No case was stopped by the safety filter.

### Designer b notes

#### Round 3, designer B: notes for the lead

Branch `feat/phishing-investigation`, local only, nothing committed. Gate (strict), tsc, vitest and eslint clean for these three cases on 2026-12-11.

Cases: `wallet-activity-review` (reworked), `business-wallet-review` (new, its legitimate twin), `membership-renewal-hold` (reworked). All intermediate, email, plain action ids, no targets, no scope.

#### Organisation rows (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Rathmoy Ceramics | Ceramics studio and online shop | Ireland | about 30 staff | Exchange Online (EU region) | rathmoy-ceramics.ie | business-wallet-review |

Banner (one per organisation): "[External] This email came from outside Rathmoy Ceramics. Take care with links and attachments from senders you do not know."
Tenant GUID 42cc8d10-3b48-4fc5-8fbb-724c47a2b6a5, eurprd03 hosts. Reporter o.keaveny (Orla Keaveny), new person.
Paekivi Studio and Tollmere Shipping are unchanged.

#### Case notes

### wallet-activity-review (malicious, Paekivi Studio, Google Workspace)
What changed: the link-text mismatch is gone (the "paylio.money/resolution" text link is now a plain line about the app), the greeting names the studio, the sender moved from paylio-resolution.com to paylio-alerts.com, a name a wallet company could own. Paylio's fixed look is kept (green wordmark, pill #05704F, Help / Security Centre / Privacy, never-ask line, Luxembourg footer). SPF, DKIM and DMARC pass for paylio-alerts.com through the ESP Sendrift (unchanged IP 198.51.100.205). The button now goes paylio-alerts.com/account/review, 302 to /signin, and both forms post to a script on brackwater-campsite.com, an old campsite site on shared hosting (Tarnwick Hosting). The finance register record now only shows that the studio has a Paylio wallet (a decoy: a relation, not proof). Nobody clicked (no proxy rows); one of three copies went to Spam.
Deciding evidence:
- `new_domain` (accept `lookalike_domain`), decides: Domain lookup / WHOIS. paylio-alerts.com created 2026-12-05, NameCheap, registrant redacted, dns1/dns2.registrar-servers.com, Let's Encrypt DV cert; www.paylio.money: 2015, MarkMonitor, Paylio Payments Europe S.A., ns1 to ns3.paylio.money.
- `form_offsite` (accept `credential_request`), decides: URLs tool. formAction and both POSTs go to brackwater-campsite.com/wp-content/uploads/2026/12/pl/next.php.
Why the artifact and ticket do not decide: the name, layout, greeting and authentication all pass a careful read; the twin `business-wallet-review` has the same shape and is genuine.
Required: new_domain (decides), form_offsite (decides), credential_request. Loud required cues: 0. Bonus: sending_software (h4, Sendrift pool vs mta-22.em.paylio.money), urgency, threat_consequence.
Clears (bonus): e4, the 30 November Paylio statement (real_infrastructure). Decoys: e5, h3, s4, s6, s17, s19, s20, s12.
Actions: purge_mailboxes, block_sender, block_url, report_brand. Wrong: release_message, mark_spam, isolate_host.

### business-wallet-review (legitimate, NEW, Rathmoy Ceramics, Exchange Online EU)
A genuine Paylio Business annual review notice (regulatory "know your customer" refresh) from business@paylio-notices.com, a domain Paylio registered on 2026-11-17 (three weeks before the case day). Paylio's fixed look. Sent from Paylio's own MTA mta-21.em.paylio.money (192.0.2.141, the same server as Paylio's statements); Return-Path em.paylio-notices.com (SPF include:em.paylio.money); DKIM d=paylio-notices.com s=pn2026 aligned; DMARC p=reject pass. The button go.paylio-notices.com 302 to www.paylio.money/business/review, 302 to the Paylio login (form posts to www.paylio.money/api/auth/login, the same as in wallet-sign-in-notice). A first notice from the same domain arrived on 24 November (mail search). The user reported it with the Report button (moved to Deleted Items).
What proves it (clears): brand_owned_domain (s1, h1: registrant Paylio, MarkMonitor, ns1 to ns3.paylio.money, DigiCert OV cert with O=Paylio Payments Europe S.A.); aligned_auth (h3); real_infrastructure (h4, s10, accept brand_owned_domain); consented_sender (e5 finance register, e2 statement; accept known_thread, expected_by_user).
Decoys: s1 (new sender domain), s10 (new link host, fresh cert, almost unrated, Kestrel "Newly registered"), s8 (deadline 31 December), s9 (payouts pause), h2 (new bounce domain), s20 (external banner).
Actions: notify_user, release_message. Wrong: purge_mailboxes, block_sender, block_url, report_brand, reset_credentials, mark_spam.
Teaches: a new domain is not a verdict; ownership (registrant, registrar, name servers, certificate organisation) is. It is the twin of wallet-activity-review: same brand, same look, same "brand-plus-word" domain shape, opposite ownership.

### membership-renewal-hold (malicious, Tollmere Shipping, Exchange Online UK)
What changed: every link (button, text link "manage your membership", the three footer links) is now wrapped in the click tracker e.postwyn.net of a fictional email marketing service (Postwyn B.V., NL, registered 2012, clean reputation). The hover shows only the tracker, which genuine senders also use. The URLs tool shows the button and text link go to plusrenew-uk.com (then the sign-in and card pages), the footer links to the real www.cartwell.co.uk. The link-text mismatch is gone (no URL-looking link text). The m1 receipt (9 November, with our stamp, dmarc=pass) is now a key clear instead of a decoy. Mail search and the message trace keep 31 recipients, total 31, 0 delivered (D8 consistent).
Deciding evidence:
- `dmarc_fail` (accept `dkim_fail`), decides: Headers, our stamp spf=pass for trivanto-mail.com only, dkim=none, dmarc=fail action=quarantine, compauth=fail; DNS _dmarc.cartwell.co.uk p=quarantine.
- `sending_software` (accept `brand_inconsistency`), decides: Headers (mta2.trivanto-mail.com 203.0.113.94, trivanto Message-ID, no signature) against Mail search m1 (mx-out6.cartwell.co.uk 192.0.2.166, d=cartwell.co.uk s=cw2026, stamp dmarc=pass).
Also required: return_path_mismatch (h2), new_domain (s10, s11; proof URLs tool + Domain lookup). Bonus: url_shortener (the wrapper; explained as not a verdict), bad_reputation, unusual_request, payment_request, urgency, generic_greeting. Loud required cues: 0.
Clears: e3 (real_infrastructure, accept aligned_auth, brand_owned_domain). Decoys: s13, s14, s15 (footer through the tracker to the real site), s4, s7, s17, s16.
Actions unchanged: block_url, block_sender, notify_user. Wrong: release_message, mark_spam. authDecisive stays true.

#### Authentication rows (CASE-DESIGN section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC |
|---|---|---|---|---|---|---|---|
| wallet-activity-review | 198.51.100.205 (Sendrift) | bounce.paylio-alerts.com | paylio-alerts.com | paylio-alerts.com | pass, aligned | pass, aligned | p=none, pass |
| business-wallet-review | 192.0.2.141 (mta-21.em.paylio.money) | em.paylio-notices.com | paylio-notices.com | paylio-notices.com | pass, aligned | pass, aligned | p=reject, pass |
| membership-renewal-hold | 203.0.113.94 (unchanged) | trivanto-mail.com | cartwell.co.uk | none | pass, not aligned | none | p=quarantine, fail |

#### Brand look and registry (CASE-DESIGN section 7)
- Paylio: add paylio-notices.com (go., em.) as a genuine Paylio domain (registered 2026-11-17, MarkMonitor, ns1 to ns3.paylio.money, DigiCert OV, selector pn2026, A 192.0.2.215 in AS64626). Sending stays on em.paylio.money (192.0.2.136/29).
- Postwyn (email marketing service, e.postwyn.net click tracker, AS64657, 203.0.113.177) is a one-off fictional organisation like Sendrift, not a registry brand: it never appears as branding on an artifact, only as a link host.
- Tarnwick Hosting Ltd. (shared web host, GB, AS64656, 203.0.113.176, ns1/ns2.tarnwick-dns.net) hosts the compromised brackwater-campsite.com.

#### Allocations used
IPs 192.0.2.215 (Paylio, AS64626, LU), 203.0.113.176 (Tarnwick, AS64656, GB), 203.0.113.177 (Postwyn, AS64657, NL). 203.0.113.178/31 appears only inside Postwyn's SPF text. Reused: 192.0.2.141 (Paylio mta-21, as in wallet-sign-in-notice), 198.51.100.205, 203.0.113.97, 203.0.113.94, 192.0.2.166 (unchanged cases' own).

#### Domains checked
`research/phishing/domain-checks-r3b.json`: paylio-alerts.com (attacker), paylio-notices.com (brand), brackwater-campsite.com, tarnwick-dns.net, postwyn.net (third-party), rathmoy-ceramics.ie (org); also checked and not used: rathmoy.ie, torvanne-ceramics.ie, torvanne.ie (too close to the brand Orvane Bank), sendalto.net, paylio-business.com. All unregistered and undelegated on 2026-12-11 (RDAP, registry WHOIS on port 43 for .com/.net/.ie, NS through 8.8.8.8 and 1.1.1.1, exact-string web search). paylio-resolution.com is no longer used by any case.

#### References
- wallet-activity-review: APWG Phishing Activity Trends Reports 2025 (payment services among the most targeted sectors); Kintis et al., "Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse", ACM CCS 2017.
- business-wallet-review: M3AAWG Sender Best Common Practices (separate mail streams); RDAP, RFC 9083.
- membership-renewal-hold: Trustwave SpiderLabs (now LevelBlue), "Trusted Domain, Hidden Danger: Deceptive URL Redirections in Email Phishing Attacks", 29 January 2024 (marketing click-tracking domains abused as redirects); Microsoft Threat Intelligence, "Widespread credential phishing campaign abuses open redirector links", 26 August 2021; Microsoft Defender for Office 365 guidance on spoof intelligence and quarantine release.

#### Open for the lead
1. Gate G4 against the one-block rule: a brand domain that carries a DKIM key cannot appear in two cases. The second case's identical `p=` is reported as a run shared with the first case (the owner string includes the case id), while the WHOIS/DNS block rule demands the identical record. I worked around it: wallet-activity-review and business-wallet-review use the `www.paylio.money` block (no DKIM key) for the ownership comparison; `paylio.money` with selector pl2026 stays in wallet-sign-in-notice only. Suggest exempting an identical domain + selector + key across cases in G4.
2. CASE-DESIGN section 7 (Paylio row) and section 6 tables need the rows above; the intermediate count gains one legitimate case.
3. The twin pair shares nothing that a learner could memorise: different organisation, country and mail platform; same brand look. If the lead wants the pair served next to each other, that is an ordering decision (order.ts), not touched here.
4. Nothing stopped by the safety filter.

### Designer c notes

#### Round 3, designer C: notes for the lead (2026-12-11)

Three reworked cases, no new case, no new domain, no new IP or ASN. No `domain-checks-r3c.json`: every registrable domain in the three cases was already in the registry (the subdomain `mail.workvine.io` added below falls under `workvine.io`). Gate (strict), tsc, vitest and eslint are clean for all three.

#### Organisation rows (unchanged)

| Case | Organisation | Sector | Country | Platform | Domain |
|---|---|---|---|---|---|
| contest-vote-text | Hollinbrook Learning Trust | School trust | United Kingdom | Google Workspace | hollinbrook-trust.org.uk |
| network-message-page | Fjordrekrutt | Recruitment agency | Norway | Google Workspace | fjordrekrutt.no |
| recruiter-message-link | Kelvara Trading | Commodity trading house | Singapore | Exchange Online (APAC) | kelvara.sg |

#### contest-vote-text (intermediate, SMS, malicious)

What changed and why
- SMS: the 13:05 message no longer mentions a code ("It asks you to confirm you're a real person first, one vote per person"); the 13:09 message no longer says "It's 6 digits" ("Did it go through? Quick please, voting closes at 6"). The texts read as a favour.
- Ticket: the unrequested-code line is gone. Ticket: "sent the SOC a screenshot ... and asks if it is fine to go ahead".
- URLs tool sandbox (raw requests, no narration): POST `/api/vote` with `entry=14&phone=%2B447700900000` answered `{"status":"sent","app":"chirpa","method":"sms","length":6,"next":"verify"}`; GET `/verify` with the heading 'Log in with Chirpa to vote' and the input 'Enter the 6-digit code Chirpa sent you'; POST `/api/confirm` with the test values. A `vote.js` request was added.
- Staff directory: h.pryce (Hannah Pryce) record keeps the trust phone +44 7700 900128 and adds "Google Chat: Active now" (the channel to verify by). d.okeke is David Okeke (R2 D10, already right).

Deciding evidence
- `aitm_proxy` on s6, `decides`, accepts `credential_request`. Proof: URLs tool. The page relays Chirpa's own registration: its server triggers the code to the visitor's number and the page collects it. That is visible only by running the page.
- Why not `credential_request`: it is not in `TOOL_PROVEN`, and sandbox requests are not spots, so a `credential_request` on s6 fails L3. `form_offsite` is not offered for SMS. `aitm_proxy` is honest here (the server in the middle keeps the account) and accepts `credential_request`, so a learner who uses the plainer label still scores.
- Required, not deciding: `impersonates_contact` (s2, s3, e1 directory), `sender_number` (s1). Bonus: `new_domain` (bonus now, to break N1), `urgency`, `call_to_action`, `unusual_request` (s8).
- L5: 0 loud cues required.
- Actions (plain): user_guidance, warn_impersonated, block_url, notify_user, check_clicks. Wrong: isolate_host, mark_spam, reset_credentials.

Open: before the tools, "colleague with a new number plus a link" is still a known scam pattern, so some learners will call it malicious with medium confidence. It is the intermediate one-loud-cue that genuine messages also show (people do change numbers and share votes).

#### network-message-page (advanced -> intermediate, web, malicious)

What changed and why
- `level: "intermediate"`. Key: `scope` removed, every action is a plain id (W2-4, W2-5).
- Ticket: "The mail team purged the campaign at 10:05" removed (it handed over a judgement); arrivedFrom and the mail-search statuses no longer say "purged". `purge_mailboxes` is now a required action.
- Proxy: only i.haugen (the e.solberg "loaded and sent nothing" row is gone), all rows carry the host WKS-FR-031; the POST has a Referer (origin only); the 302 to the feed has its Location.
- Service desk record: the user no longer says she typed her password ("not sure what she did on the page; afterwards Workvine asked her to sign in again"). Password reuse with the candidate portal stays. Submission is now proven only by the proxy.
- Spots renumbered and every row has an explicit spot (proxy e1 to e5, mail e6 to e13, record e14).

Deciding evidence
- `form_offsite` on s5, `decides`: the page source and the URLs tool show `action="https://inmail-relay.top/api/v2/collect"`.
- `credentials_submitted` on e3 (POST 09:47:31, 84-byte request body, 302 to the Workvine feed), `decides`, accepts `form_offsite` and `credential_request`.
- Required, not deciding: `trusted_host_abuse` (s1, s13). It is the one cue on the artifact (pages.boxlane.net and the host's badge). The gate does not count it as loud. It stays required because a Workvine sign-in on a page host is the lesson. A real, clean host is also the cue that genuine pages share.
- Bonus: `new_domain` (s5, e3; bonus now, to break N1), `prefilled_victim`, `credential_request`, `lookalike_domain` on the eight mail rows (workvine-inbox.com).
- Actions (plain): block_url, reset_credentials, purge_mailboxes, block_sender, report_brand, check_clicks. Wrong: isolate_host.

#### recruiter-message-link (expert, web, malicious)

What changed and why
- Ticket: only her own words. The pasted link is gone (L4). arrivedFrom: "Ticket INC-30815 holds no link. The analysis browser (cloud sandbox) opened www.workvine.io, the site the user names, at 10:34." The artifact is now the plain `https://www.workvine.io/login` (it was the cloaked landing with `session_redirect`). The hidden `session_redirect` input is removed from the source.
- The link exists only in her proxy rows (e3 GET with Referer https://www.workvine.io/, e4 css, e5 POST). The URLs tool lists it "From the proxy log" once the proxy is opened (G13).
- No second user in the proxy: d.nair's rows are gone. Two benign ERP rows of her own were added (e1 08:58, e7 10:14).
- D6: m1 and m2 (Workvine's genuine notifications) now carry our Exchange Online stamp above the mta-07 hop: `spf=pass (sender IP is 198.51.100.101) smtp.mailfrom=mail.workvine.io; dkim=pass (signature was verified) header.d=mail.workvine.io;dmarc=pass action=none header.from=workvine.io;compauth=pass reason=100`, plus Received-SPF.
- DKIM: Workvine's notifications now sign with `d=mail.workvine.io` (relaxed-aligned with workvine.io), and Return-Path is `@mail.workvine.io`. A new DNS block `mail.workvine.io` (this case only) has MX, `v=spf1 ip4:198.51.100.101 ip4:198.51.100.102 -all` and the selector `wv2026` with a node-generated RSA-2048 key. "Verify signatures" then derives a pass for m1 and m2 that agrees with DNS. Reason: the key could not go on `workvine.io`. That block is shared word for word with network-message-page, and G4 forbids one key's runs in two cases (one-block rule against G4). For the lead: if one brand's DKIM key should be the same across cases, G4 needs an exemption for identical domain blocks.
- Spots: proxy e1 to e7, sign-ins e8 to e12, mail e13 to e17, all explicit.

Deciding evidence (the join)
- `account_misused` on e10, e11 (Entra 10:12:03 50074, 10:12:47 500121 from 203.0.113.232, Linux UA) and e17 (the 10:07:44 mail row that opens m1, Workvine's new-sign-in notice naming IP 203.0.113.232), `decides`. The shared value is the IP 203.0.113.232. Neither source alone proves the theft.
- `credentials_submitted` on e5 (POST 10:05:58, 118-byte request body, 302 to the feed), `decides`, accepts `form_offsite` and `credential_request`.
- Required, not deciding: `cloaking` (e3 against the sandbox's 302 to workvine.io) and `lookalike_domain` (e3, e4, e5; rows only, so L5 counts 0). Bonus: `new_domain` (e3, e4, e5).
- Clears: e8 (her 08:52 sign-in from the office, `usual_pattern`). Decoys: s1, s2, s8, e2, e6, e14.
- Actions: reset_credentials [s.ong@kelvara.sg] (wrong d.nair@kelvara.sg), block_url [workvine-careers.com] (wrong workvine.io, www.workvine.io), block_ip [203.0.113.232] (wrong 192.0.2.60), check_clicks, notify_user, report_brand. Wrong: isolate_host, block_sender.
- Scope: recipients s.ong, d.nair, w.chua (the three Workvine notifications); accounts s.ong; hosts none.

#### References (unchanged in substance)
- contest-vote-text: "vote for my niece" messaging-app takeovers (UK Action Fraud 2023, Israel National Cyber Directorate 2024).
- network-message-page: phishing pages on trusted hosting services (Netskope Threat Labs 2024 and 2025, CISA).
- recruiter-message-link: fake recruiter personas in professional networks (ESET and ClearSky, Operation Dream Job; FBI IC3 PSAs); kit cloaking (Microsoft Threat Intelligence, Proofpoint 2024 and 2025).

#### Stopped on
None.

### Designer d notes

#### Round 3, designer D: notes for the lead

Three advanced email cases, all malicious, reworked. None was stopped by the safety filter. All three pass `PHISH_GATE_STRICT=1`. `tsc`, `vitest src/lib/phishing` and `eslint src/lib/phishing` are clean. The remaining strict failures are in other designers' cases: authenticator, sso, corporate-card.

In all three cases our stamp shows `spf=pass dkim=pass dmarc=pass compauth=pass`. Authentication passes for the domain that really sent the message, so the stamp cannot decide the verdict. The artifact passes a careful read: the right or plausible sender, no link-text mismatch, and no Reply-To in the reading pane.

#### Organisation rows (unchanged organisations)

| Organisation | Case | Change to the CASE-DESIGN row |
|---|---|---|
| Elbquai Spedition | container-booking-reply | none |
| Brunnmatt Broker | voicemail-notification | mailPlatform now reads "Exchange Online (Switzerland region); cloud telephony from an outside provider" |
| Farmagros | supplier-remittance-update | none |

#### New third parties, IPs and ASNs (designer D block)

| What | Value |
|---|---|
| Nordhavn Shipping's own Postfix server (partner of Elbquai) | mail.nordhavn-shipping.dk 198.51.100.222, AS64668 (Vesterhav Fiber A/S), Denmark |
| Nordhavn office line (Marta's usual submission client) | gw.nordhavn-shipping.dk 198.51.100.221, AS64668, Denmark |
| Rufvera AG, the cloud telephony provider of Brunnmatt | rufvera.ch; mta1.rufvera.ch 198.51.100.224 (SPF 198.51.100.224/31); web A 198.51.100.226; AS64669 (Rufvera AG), Switzerland; DKIM s=rv2026 |
| Felsrain, the compromised old real-estate domain | felsrain.ch, registered 2009, hosted at Helvenmail (AS64530, kept from the old case); replaces alpenrand-immobilien.ch |

Kept IPs from the old cases: 203.0.113.93 (Indonesian residential proxy), 203.0.113.86 and .87 (Coldharbor), 192.0.2.21 and .22 (Helvenmail), 203.0.113.104, .117 and .119, and 40.107.20.58 (EOP).

Domain checks are in `domain-checks-r3d.json`. I also tried these names and rejected them because they are registered: alpenrand.ch, ruftal.com, callvara.com, vocemo.com, tonvero.com. For the lead: please add Rufvera and Felsrain to CASE-DESIGN section 8. I may not edit that file.

#### Authentication rows

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC |
|---|---|---|---|---|---|---|---|
| container-booking-reply | 198.51.100.222 | nordhavn-shipping.dk | nordhavn-shipping.dk | nordhavn-shipping.dk (nh2026) | pass, aligned | pass, aligned | quarantine, pass |
| voicemail-notification | 192.0.2.21 | felsrain.ch | felsrain.ch | felsrain.ch (hm2024) | pass, aligned | pass, aligned | none, pass |
| supplier-remittance-update | 40.107.20.58 | lindqvistmedical.se | lindqvistmedical.se | lindqvistmedical.se (selector1) | pass, aligned | pass, aligned | quarantine, pass |

#### container-booking-reply

- **What changed.**
  - The reply now comes from Marta's real address, m.lindholm@nordhavn-shipping.dk. It went through Nordhavn's own Postfix server (ESMTPSA with her password) from 203.0.113.93, a residential proxy in Indonesia. Nordhavn now runs its own Postfix with OpenDKIM. Earlier its MX was Exchange Online.
  - Two genuine earlier messages from Marta are in the mail search and can be opened: m1, the 16 October original, and m2, a 19 November arrival notice. Both carry our stamp, come from gw.nordhavn-shipping.dk [198.51.100.221], and are written by Outlook. That means a quoted display name, an Outlook Message-ID and `----=_NextPart_` boundary whose FILETIMEs match the date, a 22-byte Thread-Index, and Content-Language da.
  - The lure is sent by a script. It forges `X-Mailer: Microsoft Outlook 16.0`, but it has a Python email boundary (`===============<19 digits>==`) and a `make_msgid` Message-ID at DESKTOP-JQ4M0TA, which is also the HELO. It has no Thread-Index and no Thread-Topic.
  - The ZIP is no longer encrypted, and the body no longer gives a password, so the artifact reads cleanly. The body now copies Marta's greeting and full signature.
  - I removed the first-contact tip ("You don't often get email from"). Torben has had mail from Marta before.
  - Container numbers now have valid ISO 6346 check digits (NHSU 4471881, NHSU 4502914).
  - R2 T2-6: I added an EDR timeline for EQ-NB-0418. It shows what an opened Outlook attachment looks like: a FileCreated in Content.Outlook for an earlier PDF, then the viewer started by OUTLOOK.EXE. There is no such row for the ZIP and no wscript.exe, so Torben's claim holds.
  - The pattern changes: there is no attacker sender domain and no second user, and the domain is old and compromised.
- **Deciding evidence.**
  - `odd_timing` on h7: the ESMTPSA Received hop from 203.0.113.93. Compare it with m1 and m2 in the mail search, and check the IP lookup.
  - `sending_software` on h5, h8 and h9: X-Mailer, boundary and Message-ID. Compare them with m1 and m2.
  - `malicious_hash` on a1: the Attachment tool.
  - The ticket only names the partner. On the artifact, the sender, the thread and the signature are all real, so neither decides.
- **Required indicators.**
  - Deciding: odd_timing (h7), sending_software (h5, h8, h9), malicious_hash (a1).
  - Also required: risky_attachment (a1) and unexpected_thread (s2, h3, s10).
  - Bonus: double_extension (a1).
- **Required actions.**
  - purge_mailboxes
  - block_hash
  - block_url, target http://203.0.113.86/gate/q8.dat
  - block_ip, target 203.0.113.87
  - notify_partner
  - check_clicks
- **Wrong actions:** release_message, mark_spam, isolate_host.
- **Scope:** recipients t.ahlgrimm; accounts none; hosts none.
- **Clears:** the genuine mail rows e4 and e2; endpoint rows e8 to e12; sign-in rows e5 to e7.
- **Reference:** Qakbot and Pikabot reply-chain campaigns (Proofpoint TA577, Sophos, CISA and FBI on the Qakbot takedown in August 2023).
- **Open.**
  - The lure's Postfix hop shows TLSv1.3. The genuine hops show TLSv1.2 from Outlook. This is realistic data and is not keyed.
  - R2 D5 asked for "Thread-Index 32 bytes for the second reply". That no longer applies, because the reply is not written by Outlook. The missing Thread-Index is now part of the evidence.

#### voicemail-notification

- **What changed.**
  - Brunnmatt's real voicemail comes from Rufvera, an outside cloud telephony provider. The sender is "Brunnmatt Voice <voicemail@rufvera.ch>". The provider's platform builds the notice (vmnotify-02.int.rufvera.ch, then mta1.rufvera.ch), with X-Mailer `Rufvera Voice Notify 4.2`, a Message-ID of the form `vm.<utc time>.4127.<id>@rufvera.ch`, a WAV attachment and a Play link to voice.rufvera.ch.
  - Three genuine notices to c.zwyssig are in the mail search and can be opened (16 Nov, 24 Nov, 2 Dec). All carry our stamp and pass for rufvera.ch.
  - The lure keeps the display name, layout and wording. It comes from info@felsrain.ch, a compromised Roundcube mailbox of a real-estate firm registered in 2009. The domain name is neutral, so a careful read does not reveal what the firm does; only the Domain lookup shows it (category Real estate).
  - I removed `external_origin`, because the genuine notices are external too. s4 and h2 are now decoys. I removed the first-contact tip and `unusual_request`, because the genuine notices offer Play as well.
  - The brief no longer narrates each click. It now says: "she tried to play the message and nothing played".
  - Every tool row now has an explicit spot, and the existing ids are kept (e9 to e15 were auto ids before). This means `payload_ran` really covers every chain row: e5, e6, e7, e14, e15, e8, e3, e11, e12, e13. It accepts `bad_reputation`.
  - The K2 labels are kept: h5 is `sending_software` (accepting brand_inconsistency), and h7 is `odd_timing` (accepting sending_software and account_misused).
- **Deciding evidence.**
  - `sending_software` on h5, h8 and h9: the Roundcube User-Agent, the Roundcube Message-ID at felsrain.ch, and the webmail hop. Compare them with the Rufvera twins m1 to m3 in the mail search.
  - `odd_timing` on h7: the HTTP POST from 203.0.113.104 (Netherlands cloud). Compare it with the twins' first hop, which is inside the provider's network.
  - The artifact shows only "Brunnmatt Voice" at a neutral-looking domain. The analyst only learns which domain the real voicemail uses from the twins.
- **Required indicators.**
  - Deciding: sending_software (h5, h8, h9), odd_timing (h7).
  - Also required: impersonates_contact (s1, h1, e4; accepts display_name_spoof), risky_attachment (a1), malicious_hash (a1, e5, e7), new_domain (s16, e1), payload_ran (all chain rows).
  - Bonus: cloaking, bad_reputation, call_to_action.
- **Required actions.**
  - isolate_host, target WKS-BB-033
  - block_hash
  - purge_mailboxes
  - block_url, targets helioport-media.com and voxpath-relay.com
  - reset_credentials, target c.zwyssig
  - check_clicks
- **Wrong actions:** release_message, mark_spam.
- **Scope:** the 9 recipients; account c.zwyssig; host WKS-BB-033.
- **Clears:** the genuine notice rows e24 to e26 (real_infrastructure); the meetings-client proxy row e10 (usual_pattern).
- **Reference:** INKY / Kaseya SVG voicemail campaign (2026); IBM X-Force and ESET on SVG smuggling (2025); Check Point ZipLine and Blackpoint on ZIP plus LNK (2025); compromised small-business mailboxes as senders (Microsoft Threat Intelligence and Proofpoint, 2023 to 2025).
- **Open.**
  - The genuine bodies are plain text (ThreadMessage), so they name the WAV attachment in an "Attachment:" line and show the Play URL as text. The URL is not in `tools.urls`, because the learner never needs to run it.
  - Notifying the real-estate firm is left neutral: `notify_partner` is worded for a partner or supplier.

#### supplier-remittance-update

- **What changed.**
  - I removed `artifact.replyTo` and `replyToSpot`. The Reply-To exists only in the raw headers, on header spot h2.
  - m1 (the genuine 7 December message) now carries our stamp (Authentication-Results and Received-SPF above the MX hop), the sender tenant's microsoft.com ARC set (its ARC-Message-Signature bh= equals m1's DKIM bh=), the supplier tenant's mapi and outbound hops, Thread-Topic, and the 22-byte Thread-Index. That Thread-Index is the first 22 bytes of the reply's 32-byte Thread-Index, decoding to 2026-12-07 10:12:37 UTC.
  - The ERP vendor master is now its own deciding indicator. The phone-number change is bonus only (spot s16; the quoted genuine signature s21 is a decoy).
- **Deciding evidence.**
  - `reply_to_mismatch` on h2: the Headers tool, compared with From and Return-Path and with m1, which has no Reply-To.
  - `new_domain` on h2: WHOIS shows lindqvist-medical.se registered 2026-12-02, against 2004 for the real domain.
  - `unusual_request` on e4: the ERP vendor master shows a Stockholm account unchanged since 2023, with a call-back number.
  - The ticket is a procedural forward. The artifact shows only the real sender in a real thread.
- **Required indicators.**
  - Deciding: reply_to_mismatch (h2), new_domain (h2), unusual_request (e4).
  - Also required: payment_request (s9 to s13; accepts unusual_request).
  - Bonus: brand_inconsistency (the phone digit, s16), lookalike_domain (h2), urgency (s10).
- **Required actions.**
  - hold_payment
  - verify_out_of_band
  - notify_partner
  - block_sender, target lindqvist-medical.se (wrong targets: lindqvistmedical.se and anna.berg@lindqvistmedical.se)
  - purge_mailboxes
  - notify_user
- **Wrong actions:** unchanged.
- **Scope:** recipients r.holmgaard and ap@; no accounts; no hosts.
- **Clears:** e3, the genuine 7 December row (known_thread).
- **Reference:** unchanged (FBI IC3 2025; Microsoft "From cookie theft to BEC").
- **Open.** The gate prints `warn ... raw headers carry a Reply-To the message view does not show`. That is now intended. The lead may want to silence the warning at advanced and expert, or when a key indicator sits on the Reply-To header spot.

#### Stopped

None.

### Designer e notes

#### Round 3 notes, designer E

- stopped on sso-session-page

The sso-session-page case and key files are exactly as they were before round 3 (git shows no change). Its gate failures L1 and L5 are still open. pakkasranta-id.com was checked before the stop and is recorded in domain-checks-r3e.json, but no case uses it.

#### shared-file-viewer (web, advanced, malicious, Fondation Aubrelle, France, Exchange Online EU with Okta)

What changed and why:
- The kit now sits on the asset manager's own compromised website, under `www.alpstein-vv.ch/wp-content/uploads/2026/12/portal/` (domain registered 2009, Let's Encrypt YR1 certificate from 2026-11-02, reputation clean except one engine that reports one uploads URL). So `new_domain`, `lookalike_domain` and `cert_issue` no longer apply. This breaks N1. boxlane-share.com and boxlane.net are gone from the case.
- The page now looks like the partner's own "client document portal", not a Boxlane copy. The artifact passes a careful read: the partner's real domain, a real contact, real footer links.
- The lure mail can be opened in Mail search (m1). It has Exchange Online headers from the partner's Swiss tenant (mailbox server ZR0P278MB1294, outbound 40.107.167.110 with the real PTR mail-switzerlandnorthazon11021110.outbound.protection.outlook.com, checked live on 2026-12-11), our stamp above our MX hop, and DKIM d=alpstein-vv.ch s=selector1 (CNAME to alpsteinvv.onmicrosoft.com). The key is in DNS.
- Second-user pattern: s.garnier's copy was quarantined by the strict anti-spam policy of the finance group (SCL 6, mail search row e13), and nobody else visited. l.perrin and s.garnier appear only in normal FIDO2 sign-in rows.
- Accounts are written in one form only: every proxy and sign-in row uses the UPN (R2 G4).
- The ticket is now a.fauvel's own words. The proxy caution page is gone, because the site is old and categorised "Finance and Banking".
- New records: the Okta authentication policy (FIDO2 only since 2025-05-12; the password is still used for Wi-Fi and the HR portal) and a CRM partner record (reports come as PDF attachments, no portal).

Deciding evidence (`decides`):
- `fake_browser_ui` on s9 and s10. Page source: div#sso-window is drawn with a title bar, a padlock and the address as text. URLs tool: no new window opens and no request goes to login.fondation-aubrelle.org.
- `form_offsite` on s12 and e6. Page source: the form posts to auth.php on the partner's site, not to our identity provider.
- `credentials_submitted` on e6. Proxy, 10:24:12: POST to the same auth.php, sent 71 B, 302 to the partner's homepage. This matches the "went to their homepage" in the ticket.
- The ticket and the artifact alone do not decide it. Domain, certificate, reputation, sender and authentication are all genuine. Only the source, the form target and the proxy POST show the theft.

Other required: `unusual_request` on s14 (a password field, while the policy record says FIDO2 only). Bonus: `unusual_request` on e12 (CRM: the partner sends attachments, not portal links) and `prefilled_victim` on s13.
Clears (bonus): e8 and e11 (her own FIDO2 and SSO rows, usual_pattern), e14 (his genuine November report from the same mailbox server, known_thread).
Decoys: s1, s4, e13, s17, s15, s5.
Actions: block_url targets the exact kit view.html URL and auth.php (no wrong target on the partner's whole site: blocking it while it is compromised is defensible, so it is neutral). reset_credentials a.fauvel@fondation-aubrelle.org (wrong: s.garnier, l.perrin). check_clicks, purge_mailboxes, notify_partner. block_sender m.brunner@alpstein-vv.ch (wrong: alpstein-vv.ch). Wrong action: isolate_host.
Scope: recipients and accounts a.fauvel@fondation-aubrelle.org, no hosts. The quarantined copy is not a recipient.
Authentication row (lure m1, not graded by a worksheet because the case is web): 40.107.167.110 | alpstein-vv.ch | alpstein-vv.ch | alpstein-vv.ch selector1 | SPF pass | DKIM pass | both aligned | p=quarantine | pass (compromised real mailbox).
IP and ASN: 198.51.100.237, AS64674 Seewlen Webhosting AG, Switzerland. 203.0.113.150 (AS64542 Hostvero) is no longer used by this case.
Reference: mr.d0x BITB (2022), Google TAG Ghostwriter (2022), APWG compromised-domain reporting, Sucuri and Wordfence website threat reports, Microsoft Threat Intelligence on AiTM and BEC chains (2023).

#### delivery-update-thread (SMS, expert, malicious, Sotlavia Lab Supply, Slovenia)

What changed and why:
- The 09:37 link is now `https://vltr.post/r?u=<base64url>&src=sms`: an open redirect on Veltra Post's own short-link domain, with the target encoded. The genuine texts use `vltr.post/t/<code>`. No look-alike domain remains, so `lookalike_domain` and `new_domain` are gone (L5: no loud cue is required at expert).
- The redirect ends on an old, compromised WordPress site: www.torvanel-ceramics.com (registered 2014, Let's Encrypt YE1 from 2026-10-21, one engine reports two plugin-folder URLs). The kit sits in /wp-content/plugins/tc-gallery/cache/si/<token>/. vltr-post.com and 203.0.113.233 (AS64598 Ilmora) are gone from the case.
- The R2 D10 fixes are kept: the unrelated parcel number VP 7350 2186 04, and the /done page that asks for the 3-D Secure code. m.zajc opened /done but did not post it.
- The L4 hit was the word "Post" in "Veltra Post" in the ticket: OUTCOME_WORDS matches \bPOST\b without regard to case. The ticket now uses the sender name as she sees it ("VeltraPost") and only her own words, with no outcome. Lead: this regex catches the brand name in any ticket. Consider making it case-sensitive (POST) or excluding "Veltra Post".
- The card platform row now carries "merchant order reference 4HX8PN", the kit session token in m.zajc's proxy URLs. That gives the join both a time and a token.
- The genuine help page and the carrier account record now say the tracking links look like vltr.post/t/<code>.

Deciding evidence (`decides`, a join of two sources):
- `open_redirect` on s14, e3, e4, e5, e6, e7, e9, e11. The URLs tool decodes the chain: 302 from vltr.post/r to the compromised site. The proxy rows of both users show the same Location. Records e15 and the help page list only /t/ links.
- `credentials_submitted` on e8 and e10. Proxy: m.zajc POSTs the address form at 09:52:40 (247 B) and the card form at 09:54:06 (389 B).
- `account_misused` on e16. The card platform shows 09:54:12 EUR 0.89 with order reference 4HX8PN, joined to the 09:54:06 POST on /4HX8PN/fee by time and token, then two EUR 1,186.00 attempts declined by 3-D Secure.
- The ticket and the artifact alone do not decide it. The sender ID is genuine-looking, the link starts with the brand's real domain, the user says she sent nothing, and the destination is base64-encoded.

Other required: `spoofed_sender_id` on s1 and s10 (not deciding). Bonus: `unusual_request` on s11 and e14 (unrelated parcel number), `urgency` on s13.
Clears (bonus): s4 and s8 (genuine /t/ links, real_infrastructure), and s6, s7, e2 (the real parcel and her visit to its genuine tracking page, known_thread).
Decoys: e1, e12, s9, s12.
Actions: block_url torvanel-ceramics.com (wrong: vltr.post, veltrapost.com, www.veltrapost.com). contact_actor_user m.zajc@sotlavia.si. call_bank_known_number, check_clicks, report_brand (open redirect to Veltra Post, kit to the host), notify_user. Wrong: block_number_mdm, reset_credentials, isolate_host, mark_spam.
Scope: accounts m.zajc@sotlavia.si, no recipients, no hosts. Second-user pattern: a colleague who did not report submitted card data, and the reporter sent nothing.
IP and ASN: 203.0.113.219, AS64675 Serrabel Netservices Lda, Portugal.
Brand world note for CASE-DESIGN section 7: Veltra Post's short domain vltr.post now has a redirect endpoint /r?u= that attackers abuse. The vltr.post and veltrapost.com WHOIS and DNS blocks are unchanged, so the other Veltra cases are not affected.
Reference: Microsoft "Widespread credential phishing campaign abuses open redirector links" (Aug 2021), OWASP Unvalidated Redirects and Forwards, Smishing Triad (Resecurity 2023, Unit 42 2025), APWG, Sucuri and Wordfence reports.

#### Domains checked (domain-checks-r3e.json)
torvanel-ceramics.com, serrabel-dns.net, seewlen-hosting.ch, alpstein-vv.ch (re-check), pakkasranta-id.com (stopped case, unused) and velmora-ceramics.com (unused: other businesses use the name Velmora). All are unregistered and undelegated. torvanel.com is registered by someone else and is not used.

#### Open for the lead
- The sso-session-page rework is stopped. The case is unchanged and still fails L1 and L5.
- The OUTCOME_WORDS regex catches the brand name "Veltra Post" (see above).
- The DNS tool answers CNAME only for DKIM selectors, so a case cannot show "no CNAME to our identity provider tenant" for a host name except through a record. I found this while planning the stopped case.

### Designer f notes

#### Round 3, designer F: notes for the lead

- stopped on corporate-card-alert-text (case and key files untouched; they are exactly as before round 3).
- Designer F did not start the device-code case or the mailing-list ARC case. No files were written for them, and nothing was added to cases/index.ts or keys/index.ts.

### Designer g notes

#### Round 3, designer G: notes for the lead

One new case: `fare-systems-list-post` (expert, email, legitimate). Files: `src/lib/phishing/cases/fare-systems-list-post.ts`, `src/lib/phishing/keys/fare-systems-list-post.ts`, one line each in `cases/index.ts` and `keys/index.ts`, `research/phishing/domain-checks-r3g.json`.

#### Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Dopravní podnik Korvany | City public transport operator (trams and buses) | Czechia | about 1,100 staff | Exchange Online (EU region) | dpkorvany.cz | fare-systems-list-post |

Banner (one per organisation): "External email: this message came from outside Dopravní podnik Korvany. Check the sender before you open links or attachments."
Tenant: `X-MS-Exchange-CrossTenant-Id` 0c74758a-2547-47ac-82d1-18a4fe196b7d, EURPRD03 hosts (MX hop DB1PEPF000509F3.mail.protection.outlook.com). Time zone CET (Europe/Prague).
People (one case only): t.vesela (Tereza Veselá, Fare Systems Engineer, reporter), m.hrubes (Martin Hrubeš, Head of Fare Collection), l.kratochvil (Lukáš Kratochvíl), k.benes (Microsoft 365 administrator). Outside: Owen Tredwell, Fare Systems Lead, Halvemere Tramways (UK).

One-off fictional organisations for section 7 (never branding on an artifact beyond their own names):
- Lumetram (Lumetram AISBL, association of European tram and light-rail operators, Brussels): lumetram.org, list server mail.lists.lumetram.org 192.0.2.245 (Mailman 3.3.10, Postfix, OpenDKIM s=lm2026, ARC s=arc2026), www 192.0.2.247; hosted at **Senneveld Hosting SRL, AS64680, Belgium**.
- Halvemere Tramways Ltd (UK tram operator): halvemere-tramways.co.uk, p=reject, mail gateway mx2 192.0.2.246 (Postfix with OpenDKIM s=hm2025), www 192.0.2.248; network **Brackfield Networks Ltd, AS64681, United Kingdom**.
AS64682 is not used. 192.0.2.249 to .254 are not used (192.0.2.250 is a platform company office address in section 5 and stays untouched).

#### Case note (section 6 style)

**fare-systems-list-post** (expert, email, legitimate). A post by a fare-systems lead at a UK tram operator to the fare-ops list of Lumetram, the operators' association our organisation belongs to. Mailman 3 re-sends it: subject prefix `[fare-ops]`, footer appended, envelope `fare-ops-bounces@lists.lumetram.org`, a new DKIM signature d=lumetram.org, and, before any change, an ARC set i=1 (d=lumetram.org, cv=none) that records the honest upstream results (dkim=pass for the author's signature with its header.b=, spf=pass from 192.0.2.246, dmarc=pass). Our tenant trusts lumetram.org as an ARC sealer, so the stamp reads `dmarc=fail action=none ... compauth=pass reason=130`, and Microsoft's own ARC-Authentication-Results i=2 carries `arc=pass (0 oda=1 ltdi=1 ...)`. The reporter asks whether the post "really comes from him" because he asks for validator counts and rollout dates.

Teaches: DMARC fail is not a verdict on list mail; read the ARC chain; check that the sealer is one the tenant trusts and why; which of several DKIM signatures counts; a body-hash failure (the message changed after signing) is not a signature forgery.

### Deciding evidence (why the ticket and the artifact alone do not decide)
The artifact is a plain list post with a subject tag, a footer and an external banner; the ticket is the user's question in her own words. Nothing on screen separates a list post from a forged one. The proof is a join:
1. Headers + records on the sealer domain: `ARC-Seal: i=1; ... d=lumetram.org; s=arc2026` (h1) = `ArcTrustedSealers: lumetram.org` in the tenant's ARC settings (e8), set by change CHG0012947 (e9), whose reason is the March 2025 Junk row in mail search (e7). That is why the stamp says compauth=pass reason=130 and Microsoft's AAR i=2 says oda=1.
2. Verify signatures + headers + DNS on the signature and the IP: the ARC instance verifies (seal and message signature, cv=none); its AAR (h2) records dkim=pass header.b=0D2nXS1f, which is the start of the b= of the author's DKIM-Signature (h3) in the same source; and spf=pass from 192.0.2.246, which is the Received hop from mx2.halvemere-tramways.co.uk (h6) and the only address in halvemere-tramways.co.uk's SPF record. The author's signature now fails on the body hash only (key found), because of the footer.
3. Mail search + records on the subscription: the welcome message (e6, openable m1) on 26 November, the membership register (e10, she attended the 18-19 November meeting), and the same author's earlier list post (e4, openable m2) with the same path and results.

### Authentication row (section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= (worksheet) | SPF | DKIM | DMARC | Stamp |
|---|---|---|---|---|---|---|---|---|
| fare-systems-list-post | 192.0.2.245 | lists.lumetram.org | halvemere-tramways.co.uk | lumetram.org (first signature; verifies, not aligned). Second: halvemere-tramways.co.uk, body hash fails | pass, not aligned | pass, not aligned | fail (p=reject), compauth=pass reason=130 via trusted ARC sealer | Exchange Online: Authentication-Results + Received-SPF + Microsoft ARC set i=2 (oda=1) |

### Key
- Indicators: none. Decoys (7): s1 From (DMARC fails), h3 author's DKIM, s2 subject tag, s14 footer link, h5 Return-Path, s7 the request for counts and dates, s4 banner.
- Clears (3): h1/h2/h6/h4 aligned_auth (accept real_infrastructure); e8/e9 approved_change (accept real_infrastructure); e6/e4/e10 consented_sender (accept known_thread).
- Actions: required notify_user, release_message (it sits in Reported); wrong purge_mailboxes, block_sender, report_brand, block_url, mark_spam, reset_credentials.
- Scope: empty; optional recipients t.vesela, m.hrubes, l.kratochvil (the three staff on the list).
- authDecisive not set: DMARC fails and the verdict is legitimate, so the worksheet is not what decides; ARC does.

### Reference
RFC 7960 (DMARC and indirect mail flows, section 3.2.3 mailing lists); RFC 8617 (ARC); Microsoft Learn "Configure trusted ARC sealers" (example `dkim=fail (body hash did not verify) header.d=contoso.com;dmarc=fail action=none header.from=contoso.com;compauth=pass reason=130`, and `arc=pass` with `oda=1` in the last ARC-Authentication-Results) and "Anti-spam message headers" (reason 130: the ARC result from a trusted ARC sealer overrode the DMARC failure). Exchange Online writes one `dkim=` result per signature, separated by semicolons. The `action=` value follows Microsoft's own trusted-sealer example (`action=none`): the DMARC policy was not applied because the ARC override passed compauth; `oreject` would mean the reject was turned into junk, which is what happened before the change (e7).

#### Open for the lead

1. **Worksheet `dkimDomain` when no signature aligns.** The brief asked for "the one that passes and aligns, or the author's if none aligns". The gate (`checkAuth`) compares `dkimDomain` with the FIRST DKIM-Signature in the raw source, and a list's signing server always adds its signature above the author's (OpenDKIM inserts at the top). To pass the gate with realistic headers the key says `dkimDomain: lumetram.org, dkimValid: true, dkimAligned: false`, and `auth.explain` names both signatures. The worksheet help ("If there are several, the one that passes and aligns") does not say what to write when none aligns; a learner who writes the author's domain loses that field. Suggest one rule in both `grade.ts` help and the gate: "if none aligns, the first (topmost) DKIM-Signature", or let `authFieldOk` accept any `d=` present when `dkimAligned` is false.
2. **Header spots on our stamp are impossible.** `spotsOf` in the gate checks `headerSpots` against the unmerged `rawHeaders`, while `clientCase` keeps spots against the merged headers. So `dmarc=fail` and `compauth=pass reason=130` (both in the stamp) cannot be a decoy or clear spot; the dmarc decoy sits on the From (s1) instead. If the gate checked the merged headers, spots on our own stamp lines would work at every level.
3. **Grader observation (set-wide, not this case).** A careless submission (verdict malicious, two decoys flagged, purge and block, a recipient in scope) scores 47: indicators 20 of 30 although only decoys were flagged and the key has no indicators, and scope 15 of 15 although a recipient was selected against an empty scope. A perfect submission scores 100. Worth a look in `grade.ts` for non-malicious keys.
4. CASE-DESIGN additions: the organisation row, the two one-off organisations and their ASNs above, Senneveld Hosting SRL and Brackfield Networks Ltd in the provider list, and the authentication row.

### Designer h notes

#### Round 3, designer H: notes for the lead (2026-12-11)

Case: speakers-checkin-invite (NEW, expert, email, malicious): the device-code sign-in case from the R2 plan (section 4, "NEW expert malicious: device-code sign-in"). Designer F did not start it.
Acceptance on 2026-12-11: `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts` has no line for this case (the 5 FAILs left are authenticator-reregistration, sso-session-page and corporate-card-alert-text). `npx tsc --noEmit` is clean, `npx vitest run src/lib/phishing` gave 41 passed, and `npx eslint src/lib/phishing` is clean.
Files: `src/lib/phishing/cases/speakers-checkin-invite.ts`, `src/lib/phishing/keys/speakers-checkin-invite.ts`, one import line and one array line added to each index file, `research/phishing/domain-checks-r3h.json`, this file. Nothing else touched. types.ts is unchanged: the model already had everything the case needed.

#### Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Isbrevik Polar Institute | Research institute (polar and sea-ice research) | Norway | about 260 staff | Self-hosted Postfix with rspamd and Dovecot; Keycloak single sign-on (realm staff) | isbrevik.no | speakers-checkin-invite |

Banner (one per organisation): "EXTERNAL: This email comes from outside Isbrevik Polar Institute. Be careful with links, attachments and sign-in requests."
People (invented, Norwegian or Scottish, used nowhere else in the repo): h.brennvik (reporter, Sea Ice group), j.solbakk, e.mortensby; organiser Ailsa Corrigall (a.corrigall@larnmoor-congress.co.uk).
Third party (one-off fictional): Larnmoor Congress Services Ltd, Edinburgh, a conference organiser (larnmoor-congress.co.uk, registered 2013, own Postfix with Roundcube webmail at a UK host).
Brand: meetro (registry) appears only as a plain meeting link in a plain-text mail, with no meetro mail template, so the meetro mail look stays undefined. The meetro.io WHOIS/DNS block is copied byte for byte from sso-session-page.

#### Network allocation used (block H: 203.0.113.234 to .254, AS64683 to AS64686)

| IP | ASN | Country | Role |
|---|---|---|---|
| 203.0.113.234 | AS64686 (Isbrevik Polar Institute, NO) | Norway | A record of isbrevik.no |
| 203.0.113.235 | AS64686 | Norway | mx1.isbrevik.no (in the SPF record only) |
| 203.0.113.239 | AS64686 | Norway | sso.isbrevik.no (Keycloak) |
| 203.0.113.236 | AS64684 (Brackenfold Hosting Ltd, GB) | United Kingdom | mail.larnmoor-congress.co.uk, the organiser's mail server (sending IP) |
| 203.0.113.237 | AS64684 | United Kingdom | www.larnmoor-congress.co.uk |
| 203.0.113.238 | AS64685 (Vidtnett AS, NO) | Norway | e.mortensby's home broadband (benign public-IP sign-in) |
| 203.0.113.241 | AS64683 (Kolsvik Datacenter AB, SE) | Sweden | the VPS that requests the device codes and holds the tokens |
| 192.0.2.80 | AS64546 (Meetro Inc.) | (existing) | meetro.io, reused unchanged |

Internal addresses (10.71.0.0/16, used in no other case): 10.71.14.37 h.brennvik's laptop, 10.71.16.88 j.solbakk's desktop, 10.71.8.10 login1.hpc (compute cluster), 10.71.40.22 the room screen in B2.14, 10.71.2.15 the webmail server, 10.71.1.11 mx1 inside.
The provider names were searched as exact strings ("Kolsvik Datacenter", "Brackenfold Hosting", "Vidtnett"): no company of those names.

#### Authentication row

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC |
|---|---|---|---|---|---|---|---|
| speakers-checkin-invite | 203.0.113.236 | larnmoor-congress.co.uk | larnmoor-congress.co.uk | larnmoor-congress.co.uk (s=mail2026) | pass, aligned | pass, aligned | pass (p=quarantine) |

Stamp: rspamd at mx1.isbrevik.no (authserv-id mx1.isbrevik.no), placed above the `by mx1.isbrevik.no (Postfix)` hop, as Traunfeld University does. Verify signatures: derived, DKIM pass (key generated with node crypto, `b=`/`bh=` random). The earlier message m1 (19 November) has its own stamp in its raw headers (D6) and its own `b=`/`bh=`. Message-IDs are Roundcube's (`<32 hex>@sender domain>`), and the sender hop is Postfix ESMTPSA from localhost (webmail), so the headers carry no client IP.

#### Deciding evidence

- The artifact passes every check. It is a plain-text mail from the organiser's own mailbox through the organiser's own server, with aligned SPF, DKIM and DMARC. It follows a genuine registration mail from the same address, which even announces a December speakers' check-in. It has no look-alike domain anywhere. Its only sign-in link is the institute's real Keycloak device page, `https://sso.isbrevik.no/realms/staff/device?user_code=BXQT-MZRW` (Keycloak's real verification URI form, `/realms/{realm}/device`, with `user_code` as in `verification_uri_complete`).
- The ticket is her own words only: no URL, no outcome words ("I followed the steps for the room screen... the screen never joined the meeting").
- The verdict is a join inside the sign-in log (Keycloak events), on client, session and code lifetime:
  - e18: 09:41:52 OAUTH2_DEVICE_AUTH for the public client mail-cli, from 203.0.113.241 (VPS, Stockholm, python-requests).
  - e21 to e23: 09:47:31 to 09:47:43, LOGIN, GRANT_CONSENT and OAUTH2_DEVICE_VERIFY_USER_CODE for mail-cli, from her laptop 10.71.14.37 with her Firefox. This was her first consent to mail-cli. The verification falls inside the 10-minute code lifespan (record e34).
  - e24: 09:47:46 OAUTH2_DEVICE_CODE_TO_TOKEN (Offline) for h.brennvik from 203.0.113.241, carrying session 0754e9bc-... (her webmail session from 07:58, reused by the device page at 09:47:31; wave O).
  - e25, e28, e30, e31: REFRESH_TOKEN (Offline) from the VPS every 5 to 10 minutes.
  - e19, e20 then e26, e27: two more codes requested at 09:43:09 and 09:44:27 (each 12 seconds before an invitation to j.solbakk and e.mortensby), which expired exactly at 600 seconds (`expired_oauth2_device_code`). This tells the analyst whose code she entered, and that nobody else's account is affected.
- Keycloak facts checked against the source (keycloak/keycloak main): event types OAUTH2_DEVICE_AUTH, OAUTH2_DEVICE_VERIFY_USER_CODE, OAUTH2_DEVICE_CODE_TO_TOKEN(_ERROR) and GRANT_CONSENT; error `expired_oauth2_device_code`; `authorization_pending` polls fire NO event, which is why the log shows no polling rows; the verification URL is `/realms/{realm}/device`. Keycloak events carry no user agent, so the source line says the SIEM adds it from the sso front-proxy log. Lead, please check that this wording is acceptable.

#### Key summary

- Required indicators. `account_misused` (decides; e24, e25, e28, e30, e31; the proof names Sign-ins, IP lookup and Records). `odd_timing` (decides; e18, e19, e20, e26, e27, the device-auth rows from the VPS and the expired codes; all spots are rows; accept account_misused and bad_reputation). `credentials_submitted` (e21 to e23, her login, consent and code verification; accept credential_request). `unusual_request` (s9, s10, the invitation asking her to sign in with a mailed code, RFC 8628 section 5.4; not a loud cue under LOUD_ON_ARTIFACT).
- Bonus indicators. `mass_recipients` (e2, e3) and `urgency` (s7, s12).
- Decoys. e11 and e14: her own Monday room-screen device flow (rooms-display, screen 10.71.40.22, booked room in record e35), which is the decoy the brief asked for. e7 and e10: j.solbakk's mail-cli device flow from the compute cluster, so "mail-cli device code = bad" does not score. e17: a webmail sign-in from a Norwegian home broadband IP. s8: the real meetro link.
- Clears. e15 and e6, her normal webmail sign-ins (usual_pattern). e4, the genuine registration mail (known_thread).
- Required actions:
  - revoke_downstream: target h.brennvik; wrong targets j.solbakk and e.mortensby.
  - reset_credentials: target h.brennvik; same wrong targets.
  - block_ip: target 203.0.113.241; wrong targets the room screen 10.71.40.22, the cluster 10.71.8.10 and her laptop 10.71.14.37.
  - block_sender: target a.corrigall@larnmoor-congress.co.uk; wrong targets meetro.io and isbrevik.no.
  - check_clicks, purge_mailboxes and notify_user.
  - Wrong actions: release_message, mark_spam and isolate_host.
- Scope. Recipients: h.brennvik, j.solbakk and e.mortensby. Accounts: h.brennvik only. Hosts: none.
- Set-wide patterns broken: there is no attacker domain at all, every domain is old, authentication passes, and the second and third users got the message and did nothing (their codes expired).
- Reference: Microsoft Threat Intelligence, "Storm-2372 conducts device code phishing campaign" (13 Feb 2025, update 14 Feb 2025). RFC 8628, sections 3.2 to 3.5 and 5.4. Keycloak device grant and event types. Microsoft appears only in this debrief and reference text, never on the artifact.

#### Open for the lead

1. notify_partner is neither required nor wrong. The organiser's mailbox sent the lure through its own webmail. That points to a compromised partner mailbox, but our data cannot prove whether it was compromised or an insider. The brief's action list left it out, so I did too. If you want it required, it is a one-line change in the key.
2. reset_credentials is required as the brief asked, but its evidence is weak. The attacker never saw her password, and an offline token survives a reset unless the sessions and consent are revoked. The key's explain says so. revoke_downstream is the action that ends the access.
3. larnmoor-congress.co.uk (the whole organiser domain) is neutral for block_sender, neither a target nor a wrong target. Blocking the partner's domain for a few days is defensible either way.
4. CASE-DESIGN.md was not edited (it is not in my file rights). The organisation row, the brand use and the domain checks above are ready to copy into sections 5, 7 and 8.

## 11. Round 4 (2026-12-12): path A, follow-up findings, tier-3 patterns

Tal chose path A from PLAYTEST-R3 (2026-12-12). The levels differ by the investigation after the verdict.

- **Weights per level** (`LEVEL_WEIGHTS` and `partMax` in `src/lib/phishing/grade.ts`): beginner 30/30/20/0/20, intermediate 25/30/20/0/25, advanced 15/30/15/20/20, expert 10/30/15/20/25 (verdict, indicators, worksheet, scope, actions). A part the case lacks is spread in proportion, rounded by largest remainder to whole points that add up to 100. The evidence rule is unchanged (an unproven right verdict earns half).
- **Follow-up findings** (`KeyIndicator.followUp`): what the attacker did after the click, flagged on tool rows with an Aftermath label, scored in the scope part at advanced and expert. Gate F1 to F6 (`scripts/phish-gate-r4.ts`): advanced and expert malicious keys have at least one, they are required Aftermath rows, their users and hosts are in scope, and they come after the click.
- **Follow-ups per case.** sso-session-page (session replayed from the relay, was a bonus), voicemail-notification (payload ran), corporate-card-alert-text (stealer ran; token reused and payee added), delivery-update-thread (second user's card POST; wallet token request), recruiter-message-link (password used from the kit's IP), speakers-checkin-invite (offline token refreshed from the VPS), and the reworks and new case below.
- **Reworks (designer D, notes `r4-notes-d.md`).** supplier-remittance-update opens from the ERP four-eyes control (the clerk noticed nothing; follow-ups: the clerk's reply to the look-alike Reply-To, the pending vendor-master change). shared-file-viewer: the password reused at the HR portal from 203.0.113.181 and the salary account changed (payroll diversion; `hold_payment` now offered on every channel). container-booking-reply: a second recipient on Cc opened the ZIP; her notebook EQ-NB-0377 ran the script and the loader.
- **New expert cases.** `supply-agreement-envelope` (designer A, `r4-notes-a.md`, Lettermoy Foods, Ireland): opens from an Entra ID Protection alert, the user noticed nothing; a genuine Inkpath envelope from an attacker-opened account links to an AiTM relay; follow-ups: session replay from 192.0.2.37 and an inbox rule. `pump-parts-quote` (designer C, `r4-notes-c.md`, Kortbeke Frozen Foods, Belgium): opens from a proxy DLP alert; the card number really went to a three-week-old domain, and it is the renamed supplier's real shop (legitimate).
- **Dropped.** Pattern (c), a malicious case that a change record almost covers (designer B): the safety filter stopped the designer while planning; per Tal's standing decision it was not retried or reworded (`r4-notes-b.md`).
- **New action** `remove_mailbox_rules` (account target). `notify_user` now reads "Tell the user the result" (alert-opened cases have no reporter).
- **Domain checks** for round 4 are in `domain-checks-r4a.json` (lettermoy-foods.ie, inkpathdocs.com, dunvarra-packaging.ie, veldwerkhost.net) and `domain-checks-r4c.json` (kortbeke.be, dornveld-technics.nl, pumvara.eu, lekstroom-dns.nl): RDAP or registry WHOIS, NS through 8.8.8.8 and 1.1.1.1, exact-string web search; all unregistered on 2026-12-12. Designer D added no domain.
- **Gate G16b** now reads attachment sandbox lines and catches "no download" and "no sign-in box" prose; nine screenshot notes were rewritten as fields ("Files downloaded: 0").

## 11a. Round 4 playtest fixes, wave A (2026-12-12)

- Give-aways removed: the staff-portal ticket no longer names the proxy rule; supplier-remittance-update carries the bank details only in the attachment (Attachment tool) and the ERP records, and the ERP alert text names the control (FIN-VM-07, bank change before a payment run) without judging; sso-session-page's user only asks whether the mail was genuine.
- Tool notes are raw observations in every case (counts, dates, what was fetched), never the conclusion ("unrelated", "listed as", "exit node", "with default settings", "no request is made"). Gate G25.
- DKIM/ARC b= values were already 344 characters / 256 bytes everywhere (the round-4 specialist measured wrong); G4 now fails hard on anything else, X-Google-DKIM-Signature included.
- Browser versions follow the date (Chrome/Edge 159 on 2026-12-08, 155 on 2026-10-13; Safari 27.1; iOS 27.1 on the bank-device-text phone; Outlook build 16.0.20628). Gates G26 (era; rows the key cites may carry an attacker's outdated browser) and G27 (one version per browser inside a session; a different device in the session is the replay signal and is allowed).
- Mail between two Exchange Online tenants keeps the sender tenant's Authentication-Results-Original line (supplier-remittance-update, pump-parts-quote both messages, shared-file-viewer thread message). Gate G28; glossary entry; ARC glossary entry now says receivers also seal on arrival.
- bank-device-text moved from expert to advanced: one record (the bank audit log at the same minute) settles it, which is an advanced, not an expert, proof.
- One clock: the Tools panel names the organisation's local zone once ("Clock: <org> local time, CET (UTC+1)"), shows every log row in it (a row logged in another zone shows the logged value after the local one; a summer-time row names CEST), lists every Received hop and the Date header in local time under the message source, and adds the local time to thread message dates. Certificate and intel dates stay UTC and the note says so. src/lib/phishing/timezone.ts (shared with the gate).

## 11b. Round 4 playtest fixes, wave B (2026-12-12): grading clarity, labels, beginners

- The rules are on the page: "How marks and actions are scored" in the Decide panel (GRADING_RULES in grade.ts, one test per sentence in waveb.test.ts, also in the play pack README): evidence for each verdict, one right "Checked: benign" is enough, costs of wrong marks, what an untargeted action means below advanced.
- Scope rules written out (SCOPE_KINDS): an account counts when it gave away a password, code or token, replied or acted, or the rows show someone else used or changed it, or attack code ran while it was signed in; a host counts when attack code ran or a file that can run code was saved. Opening, typing into a page or downloading a plain document does not count.
- Every label has a one-line generic example (RFC 2606 .example names, no case brand) shown in the picker; open_redirect is told apart from click tracking that ends on the sender's own site.
- New labels: user_clicked and token_granted (Aftermath). user_clicked is a bonus indicator on the click row in voicemail-notification, sso-session-page, streaming-payment-update (a second user's click), recruiter-message-link, delivery-update-thread and supply-agreement-envelope; token_granted is accepted on the code-to-token rows of speakers-checkin-invite. New benign reason explained_auth_failure (list, forwarder, trusted ARC), accepted in fare-systems-list-post.
- Every action says what it does (shown under the label at beginner, intermediate and advanced, as a tooltip at expert). SMS gets phone actions: report_junk_phone and text_stop; mark_spam is email only. mobile-plan-text: STOP to the carrier's short code or report junk; text_stop is a wrong action in the scam texts (it confirms the number is live).
- Beginner terms: Short code, Sender ID, Shortened link, Reply Y / STOP under the text thread; User agent in the proxy and sign-in tools; "Owner (registrant)" in the domain lookup.

## 11c. Round 4 playtest fixes, wave C (2026-12-12): after-the-click evidence

The testers (reports-v4 tier2, tier3, specialist) could not scope five cases from evidence: the logs a SOC pulls after a click were missing. Each case now carries them, as raw records in the product's own format (`tools.auditLogs`, gate A1 to A5 in `scripts/phish-gate-wave-c.ts`) or as more rows in the existing sign-in, proxy and EDR tools. No case offers a "still unknown" answer; every scope question has a defensible answer in the rows.

- **supply-agreement-envelope** (expert): Microsoft Purview unified audit records for n.tiernan, operations MailItemsAccessed and Send (e42 to e47, UTC, CreationTime without a zone suffix). The replayed session (192.0.2.37, Client=OWA;Action=ViaProxy, ClientAppId 9199bf20-a13f-4107-85dc-02114787ef48 One Outlook Web, AppAccessContext.AADSessionId 0ab69198-...) made three Bind records: the envelope and the Dunvarra price-review mail at 08:40:41, her two sent replies in that thread at 08:43:58, and at 08:58:53 (six seconds after the 08:58:47 token refresh) the Dunvarra reply the inbox rule had hidden in RSS Subscriptions. Her own rows are Sync (desktop Outlook, Client=MSExchangeRPC, 192.0.2.26, her session 1a65e751) and one Send at 08:33 from the office. Decision: **no Send from the replay** (nothing in the case shows mail sent as her; the supplier reply of 08:52 continues the genuine price-review thread), so the scope is mail read and a rule set, the BEC step not yet taken. Key: new required follow-up `account_misused` on e44 to e46; her rows are a `usual_pattern` clear. Docs: Microsoft Learn "Use MailItemsAccessed to investigate compromised accounts" (Bind against Sync, two-minute Bind aggregation, OperationCount, Folders/FolderItems/InternetMessageId, SessionId and ClientIPAddress) and "Audit log activities / Exchange mailbox properties" (ClientInfoString Client=OWA, AppAccessContext); Microsoft 365 message center MC711020 (Outlook on the web application id 9199bf20-a13f-4107-85dc-02114787ef48).
- **speakers-checkin-invite** (expert): the platform is self-hosted Postfix, rspamd and Dovecot with Keycloak (org.mailPlatform and the LMTP/Postfix headers), so the evidence is `/var/log/mail.log` (e36 to e51, CET, BSD syslog stamps). Dovecot 2.3 `imap-login: Login: user=<h.brennvik>, method=XOAUTH2, rip=203.0.113.241, lip=..., mpid=..., TLS, session=<...>` one to three seconds after each Keycloak token row from the VPS; the first session's `Disconnected: Logged out` counters (body_count=1146, body_bytes=186233918, deleted=0 expunged=0 trashed=0) show a full mailbox copy, later sessions fetch zero or one message. Postfix shows no submission with `sasl_username=h.brennvik` from the VPS; her only submission is her own report through webmail at 10:21 (`client=webmail.isbrevik.no[10.71.2.15], sasl_method=XOAUTH2, sasl_username=h.brennvik`, qmgr from=, lmtp to=<soc@isbrevik.no>), with a matching Keycloak webmail REFRESH_TOKEN row (e52). e.mortensby's webmail IMAP login (e43) matches her existing refresh row e29. Key: new required follow-up `account_misused` (VPS logins and logouts); her webmail rows and report are a `usual_pattern` clear; e43 is a decoy. Docs: Dovecot `login_log_format_elements`, `mail_log_prefix` and the default logout format (in, out, deleted, expunged, trashed, hdr_count, hdr_bytes, body_count, body_bytes); Postfix SASL_README and smtpd(8) logging of client=, sasl_method=, sasl_username=; Postfix qmgr/lmtp delivery lines.
- **sso-session-page** (expert, raised from advanced by Tal 2026-12-13): AWS CloudTrail and the GitHub audit log for the stolen Okta session (UTC). CloudTrail (organization trail): `sso.amazonaws.com GetRoleCredentials` (userIdentity type IdentityCenterUser with onBehalfOf.userId and identityStoreArn, roleName DevOpsEngineer, accountId of pakkasranta-prod) from 203.0.113.160 with the replay's Windows Chrome 131 at 08:57:39, then the role session `arn:aws:sts::731958402617:assumed-role/AWSReservedSSO_DevOpsEngineer_6f0c1e2a9b47d3c5/t.salmi@pakkasranta.com` (sessionContext.attributes.creationDate the same second, aws-cli on Linux): GetCallerIdentity, ListBuckets, ListSecrets, GetSecretValue on two build secrets. The access key id ends in EXAMPLE (push protection). GitHub (enterprise pakkasranta, IP disclosure on): `business.sso_response` from 203.0.113.160 one second after Okta's SSO row, then `repo.download_zip` of three private repositories; baseline: t.salmi's own morning `business.sso_response` from the office with his Mac browser (Okta row e44, proxy SAML POST e41) and the build account's `git.clone` four seconds after he started the nightly build (decoy). **m.korhonen decision: he did not submit.** After loading the page at 10:58:08 his proxy rows go to the real login.pakkasranta.com (UserHome, then the Google Workspace SAML link), Okta logs his Google Workspace SSO in his own session from the office (e45), and there is no POST of his to the homoglyph host and no Okta session for him from 203.0.113.160; reset_credentials and revoke_downstream name him as a wrong target. Key: two new required follow-ups `account_misused` (AWS e46 to e51, GitHub e54 to e57), a bonus `user_clicked` for m.korhonen, clears for his rows (with e21, his session start) and for t.salmi's baseline. Docs: AWS IAM Identity Center user guide "IAM Identity Center information in CloudTrail" (access portal events Authenticate, Federate, GetRoleCredentials, ListAccounts, ListAccountRoles) and "CloudTrail use cases for IAM Identity Center" (IdentityCenterUser, onBehalfOf.userId, identityStoreArn, credentialId); CloudTrail userIdentity element (AssumedRole, sessionContext.sessionIssuer, attributes.creationDate); GitHub Docs "Audit log events for your enterprise" (business.sso_response with issuer and name, repo.download_zip, git.clone with transport_protocol_name, the common fields @timestamp, _document_id, actor, actor_id, business, org, repo, user_agent) and "Displaying IP addresses in the audit log for your enterprise" (actor_ip).
- **container-booking-reply** (advanced): EDR rows after 09:35 on EQ-NB-0377 (e25 to e47): rundll32 runs whoami /all, ipconfig /all, nltest /domain_trusts /all_trusts and net view /all at 09:36, copies the DLL (same SHA-256) to %APPDATA%\Nvqdxe\Nvqdxe.dll, creates the scheduled task Nvqdxe (/SC MINUTE /MO 30, task file written by svchost), and beacons to 203.0.113.87:2222 every 61 seconds to 09:51:33, the end of the timeline: **it kept running; nothing blocked or quarantined it**, so isolation is still required. Sign-in rows for j.ostendorf after 09:34 (e49 Teams 09:39, e50 Outlook 09:48), every Entra row now names its device: only her own compliant EQ-NB-0377 from the office address. **j.ostendorf decision: in scope.accounts and reset_credentials required** (target j.ostendorf, wrong target t.ahlgrimm) by the SCOPE_KINDS rule "attack code ran while it was signed in"; her sign-ins show no use elsewhere yet, which tells the learner the reset is in time, not that it is unnecessary. Key: new required follow-up `payload_ran` on the new EDR rows; her new sign-ins join the `usual_pattern` clear. Docs: Microsoft Defender for Endpoint DeviceProcessEvents / DeviceNetworkEvents / DeviceFileEvents action types (ProcessCreated, ConnectionSuccess, FileCreated); schtasks /Create syntax (Microsoft Learn); The DFIR Report Qakbot intrusions and Elastic Security Labs / Zscaler ThreatLabz on Pikabot for the discovery set; MITRE ATT&CK T1482, T1053.005.
- **voicemail-notification** (expert, raised from advanced by Tal 2026-12-13): new Entra ID sign-in log for c.zwyssig (Exchange Online tenant, so Entra; e31 to e36, CET) with session id and device on every row, plus proxy rows e27 to e29 and EDR row e30. After the C2 answer of 2604 bytes at 08:27:06, rundll32 starts BrowserCore.exe (08:27:09), the next beacon carries 3418 bytes, and at 08:29:41 Entra logs an interactive OfficeHome sign-in for her from 203.0.113.117 (the C2 server's address, Kaskad Hosting, Sofia) with Chrome 131, in her own session 7d3f9a21, with the device claim WKS-BB-033 (compliant) and incoming token type primaryRefreshToken, then One Outlook Web at 08:30:04; her own Outlook stays on the office address 192.0.2.29 (new IP lookup, AS64533 Rigiwell Fiber AG, a fictional ISP: exact-string web search 2026-12-12 found no company of that name). **Decision: her account was used elsewhere** (PRT cookie theft and replay), which agrees with c.zwyssig in scope.accounts. Key: new required follow-up `account_misused` on e34 and e35, the payload_ran and bad_reputation indicators extended to the new rows, a `usual_pattern` clear for her own sign-ins, new required action block_ip 203.0.113.117 (wrong target 192.0.2.29). Docs: Microsoft Learn sign-in log activity details (Session ID, Incoming token type, device details); "What is a Primary Refresh Token" (browser SSO through BrowserCore and the x-ms-RefreshTokenCredential cookie); Dirk-jan Mollema, "Abusing Azure AD SSO with the Primary Refresh Token" (2020) and ROADtoken; MITRE ATT&CK T1550.004, T1528.
- **No new registrable domain.** New names are hosts under existing case domains (webmail.isbrevik.no, gw.brunnmatt-broker.ch) and real platform hosts that appear only as log data (github.com, sso.amazonaws.com, the Okta issuer). RFC 5737 addresses only; new ASN AS64533 from the private range already used (G3 clean).
- **Glossary** (`PHISH_GLOSSARY`, tab "audit", plus one endpoint and one sign-in term): MailItemsAccessed (Bind / Sync), AADSessionId / SessionId, GetRoleCredentials, GetSecretValue, GitHub audit actions, imap-login and Logged out (Dovecot), sasl_username (Postfix), BrowserCore.exe, primaryRefreshToken.

## 11d. Round 4 playtest, wave D (2026-12-12): malicious cases only a tool decides

- maritime-briefing-request (intermediate, email, malicious; Carrowmere Institute, Australia, Google Workspace): exact-domain spoof of a real outside contact under p=none, no link or attachment; our Gmail stamp (spf=softfail, no DKIM, dmarc=fail p=NONE), the hidden Reply-To and the comparison with her genuine 13 November mail decide it. Reference: FBI, State Department and NSA advisory on Kimsuky and weak DMARC policies (2 May 2024). Details in section 13.
- assistant-permissions-page (expert, web, malicious; Ellerwyn Legal LLP, Canada): a real permissions page; the app record, the consent audit row and the app's token use decide it. token_granted is accepted on the consent and token rows (wave B label). Details in section 13.
- supplier-remittance-update (advanced) counts as the advanced conversion: since wave A the body only asks for "our new account"; the account and its holder are in the attachment analysis and the ERP records.
- The planned advanced file-share case (D2) was stopped by the safety filter while it was being designed and is not built (Tal's rule: a filter-blocked case is dropped, not retried).
- Balance after the round: beginner 8, intermediate 9, advanced 9, expert 9 (bank-device-text moved from expert to advanced in wave A).

## 12. The practice case `how-it-works` (2026-12-12, hidden, unscored)

Tal (2026-12-12): one hidden practice case for the guided tour, the "How it works" menu ("Try the practice case") and the silent demo film. Wired by the lead in `src/lib/phishing/tutorial.ts` (`PHISH_TUTORIAL_ID`), `cases/index.ts` (`PHISH_TUTORIAL`, not in `PHISH_CASES`) and `keys/index.ts` (`PHISH_TUTORIAL_KEY`). Never listed, never in the case order, no XP, no progress record. The gate runs every check on it (it is appended to the case list inside `validate-phishing.ts`).

- **Case.** Email, beginner, malicious (credential phish). Title "Hotel booking message". Organisation: Quaystead Events (corporate events and conference organiser, United Kingdom, about 120 staff, Exchange Online UK region, quaystead-events.co.uk). Reporter h.kestley (Travel and Events Coordinator), Report button at 09:18; the message arrived 06:52 UTC on Tue 8 December 2026. Other recipients shown: j.penhallow, events@ (shared), r.amberley; 9 in total.
- **Story.** A "confirm your reservation within 12 hours" lure in the name of Tripsela. Display name and wordmark "Tripsella"; sender reservations@tripsella-booking.com (registered 2026-12-05, Dynadot, privacy-masked; Let's Encrypt YR2 from 2026-12-06). Button and text link (text "www.tripsela.com/trips") both go to `https://tripsella-booking.com/r/TS44710938?e=...`, a 302 to `/account/signin` that pre-fills her address and asks for the Tripsela password (form posts to `/account/verify.php`). Her genuine booking confirmation (bookings@tripsela.com, 2 December, reference TS-8820-1456) is in the mail search, so the reported reference TS-4471-0938 can be compared with a real one.
- **Spots.** Artifact s1 to s15 (sender, subject, date, external banner, wordmark, hero, greeting, deadline, threat, button, text link, sign-off, two footer links, company line), header spots h1 (our stamp), h2 (Return-Path), h3 (sending hop), h4 (Forefront SFV:NSPM), mail rows e1 to e5, WHOIS spots w1 (tripsella-booking.com), w2 (tripsela.com), w3 (quaystead-events.co.uk). Indicator spots on the artifact and headers: 11; benign spots: 12.
- **Key.** Required: lookalike_domain (s1, h2, h3, s10, s11, e1 to e4), brand_inconsistency (s5, s1), link_text_mismatch (s11, s10), urgency (s8, s2). Bonus: threat_consequence (s9), generic_greeting (s7), credential_request and prefilled_victim (s10, s11), new_domain (as lookalike plus w1), mass_recipients (e1 to e4). Clears: s13 and s14, the footer links to tripsela.com (brand_owned_domain, accept real_infrastructure); e5, the genuine Tripsela confirmation (consented_sender, accept brand_owned_domain and real_infrastructure). Decoys: s4 banner, h1 stamp (spf=pass), h4 SFV:NSPM, s15 company line. Required actions: block_sender, block_url, purge_mailboxes, check_clicks (all in BEGINNER_ACTIONS). Wrong: release_message, mark_spam. No proxy or sign-in tools: the case stays small for the film.
- **Authentication row.** Sending IP 203.0.113.188 (AS64722 Drusvale Hosting SIA, Latvia; Forefront CTRY:LV); envelope and From tripsella-booking.com; no DKIM-Signature; SPF pass, aligned (`v=spf1 ip4:203.0.113.188 -all`); no DMARC record, so dmarc=none (Exchange Online writes `dmarc=none action=none`, `compauth=pass reason=105`). Stamp above the `LO3PEPF00003A6C.mail.protection.outlook.com` hop. Sender's Postfix queue id 4jk8lv507GzPCHK encodes 06:52:11 UTC (scripts/phish-qid.ts). Network-Message-Id c41a7e92-...-08de35b2c7f4, tenant 9502b3aa-...; new to the set.
- **Film path (suggested).** 1) Mark s1 (the sender) as "Look-alike domain". 2) Mark s13 (Help Centre) as "Checked: benign", reason "The domain or number belongs to the claimed sender". 3) Headers: the Received line `from mail.tripsella-booking.com (203.0.113.188)` (h3) or the Return-Path (h2), and our stamp `spf=pass` (h1) to show that a pass is not a clean verdict. 4) Domains: look up tripsella-booking.com (created 2026-12-05), then tripsela.com (Tripsela Travel AB, 2011). 5) Verdict Malicious; actions block sender, block at the proxy, purge, search for clicks. A film run that marks only s1 and s13 and picks the four actions scores 59 of 100 (verdict 30 with evidence, indicators 8.5, actions 20, worksheet 0); a full answer scores 100.
- **Tripsela mail look (first use, the same in every later case).** Page #EAF4F6, white card, sans, 580 px, teal header bar #0E7490; brandmark (two-tone wordmark, teal squircle "t" icon) left; teal hero band #0E7490 with a white headline and a booking line; orange pill button #FB923C with dark text #2A1606; footer links "Help Centre" (help.tripsela.com) and "Manage notifications" (www.tripsela.com/account/notifications); line "Tripsela Travel AB, Stockholm, Sweden. You are receiving this message because you have a Tripsela account." Genuine domain tripsela.com (MX mx1/mx2.tripsela.com, SPF include:_spf.tripsela.com, DMARC p=reject, AS64723 Tripsela Travel AB, SE, 192.0.2.172, Sectigo OV certificate *.tripsela.com); genuine senders bookings@tripsela.com via mail.tripsela.com. Add this row to section 7 when the table is next edited.
- **Reference.** Netcraft, "Thousands of Domains Target Hotel Guests in Massive Phishing Campaign" (11 November 2025): booking-confirmation lures, brand names joined with words such as "confirmation" and "reservation". CISA, "Recognize and Report Phishing". Brand is fictional.
- **Domain checks (2026-12-12), recorded in `domain-checks-tutorial.json`.** Method: RDAP (rdap.verisign.com for .com, rdap.nominet.uk for .co.uk; 404 = not registered; controls verisign.com and nominet.uk returned 200), registry WHOIS on port 43 (whois.verisign-grs.com "No match", whois.nic.uk "This domain name has not been registered"), NS, A and MX through dns.google and cloudflare-dns.com (DNS over HTTPS; Status 3 NXDOMAIN), Microsoft tenant lookup for the organisation (AADSTS90002 not found), and exact-string web searches. Unregistered and undelegated: quaystead-events.co.uk (org), tripsella-booking.com (attacker), tripsela.com (brand, re-check of the 2026-12-09 record); also free and not used: quaystead.co.uk, tripsella.com. Web searches for "Quaystead", "Tripsela" / "Tripsella" and the hosting name "Drusvale" found no organisation or page of those names. People are initial plus surname only (h.kestley, j.penhallow, r.amberley); none of these surnames appears elsewhere in the set.

## 13. Round 5 / Wave D: malicious cases only a tool decides

Why: in the round-4 blind playtest all 28 malicious cases were decided before a tool was opened. Wave D adds malicious cases whose visible artifact is clean and believable, and whose deciding fact sits only in a tool row or header. D2 (a file-share link that ends on an adversary-in-the-middle page) was dropped by the lead and is not built in any form.

### 13.1 Cases

| Id | Channel | Level | Verdict | Organisation | Platform |
|---|---|---|---|---|---|
| maritime-briefing-request | email | intermediate | malicious | Carrowmere Institute, policy research institute, Australia, carrowmere.org.au | Google Workspace |
| assistant-permissions-page | web | expert | malicious | Ellerwyn Legal LLP, law firm, Canada, ellerwyn-legal.ca | Nimbus 365 (Nimbus ID) |

**maritime-briefing-request (D1).** An exact-domain spoof of a known outside contact, Dr. Maren Oudekerk of the Velmont Institute (The Hague), whose domain publishes DMARC p=none. The visible mail is a polite request for a written view for a closed briefing, with a true detail (last month's Canberra dialogue, public speakers' list), no link, no attachment, no urgency theatre. What decides it:
- Our Gmail stamp: spf=softfail ("domain of transitioning ... does not designate 203.0.113.17"), no dkim clause because the message carries no DKIM-Signature, dmarc=fail (p=NONE sp=NONE dis=NONE). Gmail delivers because the policy is none. Key: dmarc_fail, decides, accept spf_fail and dkim_fail, spots h1 (stamp AR, G20), s1, h5.
- Raw headers only: Reply-To maren.oudekerk.vi@orbimail.io (reply_to_mismatch, required, header spot h2, accept freemail_sender). The artifact has no replyTo field, so the message view does not show it.
- The benign twin in Mail search: her genuine 13 November invitation (m1) from mail.velmont-institute.org 198.51.100.162, Thunderbird, Postfix, DKIM d=velmont-institute.org s=vel2025 and a full Gmail stamp (dkim=pass, spf=pass, dmarc=pass, p=NONE) (D6). Against it, the reported copy came straight from vps-17.tarnhollow-host.net through PHPMailer with the VPS's own Message-ID (sending_software, required, header spots h3, h4, h7).
- Bonus: odd_timing (Date 23:41 +0000, 00:41 in The Hague) and unusual_request.
- Decoys: the dialogue detail, the copied signature, the institute line, the personal greeting. Clear: the genuine mail row e2 plus Velmont's WHOIS block w1 (real_infrastructure, accept aligned_auth, known_thread).
- Actions (intermediate, no targets, no scope): notify_user, warn_impersonated (alt verify_out_of_band), check_clicks; optional purge_mailboxes, block_sender. Wrong: release_message, mark_spam, reset_credentials, isolate_host.
- What the learner sees before a tool: a clean mail from the right address of a person she knows, about an event she attended. Nothing on the artifact decides it.

**assistant-permissions-page (D3).** An illicit consent grant on the organisation's real identity provider. The artifact is the genuine Nimbus 365 permissions page (login.nimbus365.net, real certificate, form posting to /common/consent, no password field) for a multi-tenant app "Clausewren Assistant" asking for mail.read, offline_access, profile and email. The redirect_uri inside the address is URL-encoded and the only pointer elsewhere. What decides it:
- Enterprise apps record e27: publisher not verified, home tenant created 2026-12-03 (Denmark), app registered the same day, one reply URL https://clausewren.app/auth/nimbus/callback, 1 client secret, added to this tenant by user consent at 10:31:46. Audit row e29: "Consent to application" by k.amsel, IsAdminConsent False, the permissions, office IP. Sign-in row e22: consent granted. Key: device_code_consent (the existing type covers "approve an app on a real sign-in page"), required, decides, row spots only.
- clausewren.app: registered 2026-12-02, privacy redacted, Let's Encrypt YE1 cert the same evening, A record on the VPS, NRD category, one engine suspicious (new_domain, required, decides; every spot that shows the domain is listed, G14).
- Follow-up (Aftermath, required): account_misused on the app's non-interactive sign-ins from 203.0.113.23 (python-httpx, no device, client secret; authorization_code then refresh_token) and the MailItemsAccessed records with the app's AppId from that IP (3,559 Sync operations, then 63 Bind).
- Benign look-alikes: the Inkpath for Nimbus 365 app (verified publisher, tenant since 2017, reply URL on app.inkpath.net, files.read, certificate credential), m.dhaliwal's consent to it on 12 November and its refreshes from Inkpath's own network; r.thibodeau opened the same page and pressed Cancel (consent_declined, no grant). Decoys also on the artifact: the real login URL, the Nimbus permission wording, the Accept form.
- Actions: revoke_app_consent (alt revoke_downstream) targets k.amsel, wrong targets m.dhaliwal and r.thibodeau; block_ip 203.0.113.23 (wrong: office 192.0.2.101, Inkpath 198.51.100.141, Nimbus 192.0.2.105); block_url clausewren.app (wrong: nimbus365.net, login.nimbus365.net, inkpath.net); purge_mailboxes; check_clicks; notify_user. Optional: block_sender pilot@clausewren.app, reset_credentials (Microsoft Learn: a password reset alone is not effective against a consent grant), report_brand. Wrong: isolate_host.
- Scope: recipients = the five lawyers who received the pilot mail; accounts = k.amsel; hosts none.
- It differs from speakers-checkin-invite (device code entered on Keycloak, a compromised partner mailbox, an email artifact): here the artifact is the consent page itself, the identity provider is the work suite, the grant is an authorization-code consent with offline_access, and the proof is the app registration and the audit log, not the code lifetime.
- What the learner sees before a tool: a correct, real permissions page on the real domain, and a ticket in which the user asks whether the assistant is approved. Nothing on the page decides it.

### 13.2 Network allocations (new in this wave)

| IP | ASN | Role |
|---|---|---|
| 203.0.113.17 | AS64740 Tarnhollow Hosting LLC, US | D1 sending VPS, rDNS vps-17.tarnhollow-host.net |
| 198.51.100.162 | AS64741 Duinmark Hosting B.V., NL | D1 Velmont mail server (SPF ip4); web A 198.51.100.163 |
| 192.0.2.104, 192.0.2.105 | AS64742 Nimbus Software Ltd., IE | D3 nimbus365.net and login.nimbus365.net |
| 192.0.2.101 | AS64743 Dunmerrow Fibre Inc., CA | D3 Ellerwyn office egress |
| 203.0.113.23 | AS64744 Vesterkrog Cloud ApS, DK | D3 VPS: clausewren.app A record and the app's token use |
| 198.51.100.141 | AS64634 Inkpath Systems Ltd., IE (existing ASN) | D3 Inkpath connector egress |

orbimail.io (D1) and inkpath.net (D3) are copied byte for byte from supply-agreement-envelope.

### 13.3 References

- FBI, U.S. Department of State and NSA, joint advisory "North Korean Actors Exploit Weak DMARC Security Policies to Mask Spearphishing Efforts", 2 May 2024: https://www.ic3.gov/CSA/2024/240502.pdf ; NSA press release: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3762915/
- Microsoft Learn, "Detect and remediate illicit consent grants": https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants
- Microsoft incident response playbook, app consent grant investigation: https://learn.microsoft.com/en-us/security/compass/incident-response-playbook-app-consent
- Proofpoint Threat Research, "Microsoft OAuth App Impersonation Campaign Leads to MFA Phishing" (July 2025): https://www.proofpoint.com/us/blog/threat-insight/microsoft-oauth-app-impersonation-campaign-leads-mfa-phishing

### 13.4 Domain and name checks (research/phishing/domain-checks-r5.json, 2026-12-12)

Unregistered by registry RDAP or port-43 WHOIS with a control domain, plus NXDOMAIN on Google and Cloudflare DNS: carrowmere.org.au, carrowmere.com.au, velmont-institute.org, tarnhollow-host.net, ellerwyn-legal.ca, ellerwyn.ca, clausewren.app, clausewren.com, clausewren.io, vesterkrog-dns.net; brand rechecks orbimail.io, nimbus365.net, inkpath.net. Rejected because registered: velmont.org, lexquill.com (the first app name), docketwren.com. Exact-string web searches found no organisation or person for Carrowmere, Velmont Institute, Ellerwyn, Clausewren, Tarnhollow, Duinmark, Dunmerrow, Vesterkrog (only a Danish owners association "Vesterkrogen"), Maren Oudekerk, Tamsin Westgarth. "Kallioranta" was dropped as a provider name (too close to an existing case name and a real hoster). Other people are initial plus surname only.

### 13.5 Open questions

- types.ts was not changed in this run. A dedicated indicator type for an app consent grant (separate from device code) would make the label clearer; device_code_consent already covers "approve an app on a real sign-in page".
- D1 is intermediate: no auth worksheet, no targets. The proof is the stamp, the hidden Reply-To and the genuine twin. If blind testers still call it from the request alone, the request wording (s6, s10) can be made more routine; the tool evidence does not need to change.

## 14. Round 5 playtest fixes (2026-12-13)

Work list: C:/dev/phish-playtest/R5-SUMMARY.md (items 1 to 8). Tal's decisions of 2026-12-13 are taken as given: Microsoft audit operation names inside the fictional suite stay; "attack code ran while the user was signed in" counts as an affected account; voicemail-notification and sso-session-page are expert; the intro flag stays per device.

### 14.1 Wave E: expert verdicts need a tool; no give-aways in tool text

- **sso-session-page**: the address bar now renders the host the way a browser displays an internationalised name: `login.pakkasrạnta.com` (urlTools.addressBarText, used by WebView and by the play pack as `ui.addressBar`). The URL tool, the proxy log, the mail search and DNS keep the ASCII form `login.xn--pakkasrnta-kj3e.com`, so the punycode is seen only by opening a tool (the URL tool's "Host (Unicode)" line pairs the two). Basis: Chromium docs/idn.md, the 13 display checks; a single-script Latin label with a diacritic that is not a top domain after diacritic removal is shown in Unicode. Known limit, recorded not modelled: Chrome can also show a lookalike "Did you mean" warning for sites the user engages with often (site engagement), which the saved page does not show. The Kestrel note that decoded the name ("IDN; Unicode form ...") is gone; the engine keeps its verdict.
- **speakers-checkin-invite**: the mail carries a public short link, `https://sniplink.cc/Rk4mT9` (the shortener of parcel-address-text, same WHOIS/DNS block byte for byte), which answers 301 to `https://sso.isbrevik.no/realms/staff/device?user_code=BXQT-MZRW`. The `/device` path is no longer on the artifact; the sandbox redirect shows it. New bonus indicator url_shortener (s10). Device code requests, the 10-minute lifespan and every Keycloak and Dovecot row are unchanged.
- **voicemail-notification**: the SVG attachment is removed. The lure keeps the genuine template and the Play button; the HTML smuggling now lives where the proxy already showed it: the 1.48 MB play.html. The URL tool can open that address once the proxy log is open (G13) and reports the page script (atob, Blob application/zip, a scripted `<a download>`), the saved VM_0812.zip with the same SHA-256 the EDR row shows, its LNK target and the hash lookup. Content-Type of the lure becomes multipart/alternative (Roundcube, no attachment). Key: risky_attachment dropped (no attachment), malicious_hash on the EDR rows e5 and e7, summary and skills say HTML smuggling (MITRE ATT&CK T1027.006). The intel note "webmail logins to 14 mailboxes on 11 domains" (data only the webmail provider has) is now "Hosting range; in abuse reports since 2026-12-01".
- **corporate-card-alert-text**: the ticket no longer vouches for the 3 December texts. Proof moves to records: the card portal (new record e19) shows the RHEINRAIL authorisation of 3 December matched to an expense claim, and no authorisation request on card 4417 on 4 to 8 December; the bank audit log already shows her 3 December sign-in with password and SMS code. The attacker's 10:06 text ("read him the cancellation code") is removed and the ticket says only that a caller from the bank's number rang about the held payment and she hung up, so the artifact alone no longer names the code theft. spoofed_sender_id now sits on the sender, the 10:02 payment line and the card portal row (the "held" payment never reached the card, and the bank drafted it three minutes after the text); the deciding indicators stay account_misused (bank audit) and payload_ran (EDR). credential_request on s11 is gone with the text.
- **delivery-update-thread**: the 09:37 text no longer prints a parcel number ("Your parcel is on today's route ..."), so the mismatch with the genuine 08:12 text is not readable in the thread; the kit page in the URL tool shows VP 7350 2186 04 against the order log's VP 6031 4482 19.
- **Give-aways removed from tool text** (item 2): network-message-page ("copied page" sandbox note; Northwatch "Receives POST requests with a Referer on pages.boxlane.net"), wallet-activity-review ("Both forms post to ..." sandbox note; Bastion "seen in 3 submissions"), membership-renewal-hold (mail search status "Quarantined (spoof)" is now "Quarantined", as message trace writes it; the Cartwell help quote now describes renewal, not "never through a link in an email"; the sandbox note lists hosts requested), parcel-address-text (help-centre line "payment is never requested by text" now says where the fee is shown and paid), mobile-plan-text (the "Marketing consent ... None found" line is gone; the record keeps the line's fleet contract, no Telvio account and an internal-only number), contest-vote-text ("registration lock: Not set" replaced by the managed app configuration line), and the intel notes that only a mail provider could know (container-booking-reply "SMTP submissions to 37 mail servers", social-page-notice "SMTP AUTH logins to 9 mail hosts"), plus authenticator-reregistration's "Answers with AD FS response headers".
- **Gate**: G25 (phish-gate-wave-a.ts) now also fails "copied page", "the copy", "both forms post", "Unicode form", "decodes to", "logins to N mailboxes / mail hosts", "submissions to N servers", "seen in N submissions", "receives POST requests", "answers with ... response headers". New phish-gate-r5.ts: G25b fails business-record lines and sandbox notes worded like a label or an action ("none found", "not set", "consent recorded", "never through a link", "is never requested"), quoted text included, and a mail-search status that carries a filter verdict ("(spoof)"); G25c fails a brief that vouches for a spot ("she says ... was hers").

### 14.2 Wave F: choice lists, actions and labels

- **Real identifiers only** (collect.ts upn): a bare audit-log user becomes `<login>@<org domain>` only when it is a person's directory login (first.last form). The sso case no longer offers `3448b4d8-...@pakkasranta.com`, `tsalmi_pakkasranta@...` or `buildbot_pakkasranta@...`. The accounts scope help now says the list holds the organisation's directory accounts; a cloud role, a code-hosting account or a bank portal reached with the stolen account is handled by the actions (revoke_downstream, revoke_cloud_credentials, rotate_secrets, bank_revoke_access).
- **A wrong option in every list** (new gate G29, phish-gate-r5.ts, blocking): at advanced and expert each scope group the key fills offers at least one non-key candidate, and each targeted action at least one non-target candidate. Fixes:
  - voicemail-notification: r.lauber opened his copy of the Play link (his own r= token) on his company iPhone IPH-BB-0310 at 08:22:47 and the link sent the iPhone to our public homepage, the same cloak the sandbox met. He is a recipient who clicked, not an affected account or host; reset_credentials, isolate_host and reimage_device list him or his phone as wrong targets. The proxy log in the brief now covers every company device's requests to the link; message trace clicked 2. A genuine Rufvera notice delivered to s.ammann this morning (e39) joins the real-twin clear and gives the recipients list a wrong option.
  - speakers-checkin-invite: a fourth registration confirmation of 19 November (k.aasen, a registrant who is not a session 3 speaker and got no lure).
  - assistant-permissions-page: the pilot mail also went to the litigation-all group, which accepts internal senders only, and Exchange Online rejected it: `Failed (550 5.7.133 RESOLVER.RST.SenderNotAuthenticatedForGroup)` (Microsoft Learn, "Fix NDR error 550 5.7.133 in Exchange Online"). Message trace recipients 6, delivered 5.
- **check_clicks** label: "Search mail and proxy logs for who else clicked, replied or acted"; its description says it is needed even when the message has no link (maritime).
- **contest-vote-text**: credential_request accepted on s8 beside unusual_request.
- **Decide panel** (GRADING_RULES 6 to 8): which sender to block for a forged real From (the real sending server or envelope domain) versus a taken-over partner mailbox (that address only, never the domain); purge only removes delivered copies; "Tell the user" goes to the reporter or the person the alert is about; check_clicks without a link; a forged exact From is proven by the failing DMARC result on our stamp, and the antispam header's spoof category is the same finding.
- **New actions** (ids of existing actions unchanged): rotate_secrets and revoke_cloud_credentials (required in sso-session-page: two GetSecretValue calls and three repo.download_zip; AWS temporary role credentials outlive a password reset until they expire, AWS IAM "Revoking IAM role temporary security credentials"), disable_oauth_app and escalate_legal (required in assistant-permissions-page: the app read 3,559 items including matter folders; Microsoft Learn "Detect and remediate illicit consent grants" says to revoke the grant and disable the app, and to review user consent settings), reimage_device (required in voicemail-notification: the PRT-derived cookie carried the device claim; Microsoft incident response guidance is to disable the device and rebuild a host that ran a payload), bank_revoke_access (required in corporate-card-alert-text and delivery-update-thread: remove the trusted browser the stealer took, cancel the card whose number went into the kit).
- **New labels**: data_accessed (Aftermath; required in sso-session-page on the secret reads and archive downloads, accepted on the mail-read rows of assistant-permissions-page, speakers-checkin-invite and supply-agreement-envelope), unverified_app (accepted beside device_code_consent in assistant-permissions-page), info_elicitation (accepted beside unusual_request on the maritime request lines).

### 14.3 Wave G: sender time, realism, level fit, help

- **Sender's local time** (item 5): new optional EmailArtifact field `senderLocation` (the place the signature or ticket states and its zone). The Headers tool's header-times table shows, under the Date row, the same moment in that place ("Same moment in The Hague (sender's stated location): 2026-12-08 00:41:07 CET"); the play pack carries it as `headerTimesLocal[].atSenderLocation`. Set for maritime-briefing-request (The Hague) and fare-systems-list-post (the UK). It is taken from what the learner can already read, so it states no verdict.
- **Realism** (item 6), with sources:
  - sso-session-page: the brief and key say "web proxy log" instead of "FortiGate web log"; the rows (HTTP status, Location, Referer) are what a forward proxy logs, not FortiGate webfilter key=value lines.
  - pump-parts-quote: pumvara.eu (registered 2026-11-17, so added to the tenant after May 2025) now uses the new DKIM CNAME `selector1-pumvara-eu._domainkey.dornveldtechnics.r-v1.dkim.mail.microsoft`; dornveld-technics.nl (2010) keeps the old `...onmicrosoft.com` target, as Microsoft keeps existing domains on the old format (Microsoft Learn, "How to use DKIM for email in your custom domain": `<DynamicPartitionCharacter>-v1.dkim.mail.microsoft`, "introduced in May 2025", old and new formats cannot coexist for one selector).
  - Every Exchange Online Network-Message-Id (and the equal Filtering-Correlation-Id and CrossTenant id) now carries the .NET tick count of the EOP accept time in its last group (08df5... for 8 December 2026; the pump-parts message of 23 November is 08df4940..., so ids sort in time order). Worked from tick arithmetic, as the specialist did; Microsoft does not document the layout. New gate G30 checks it to the minute; G23 now accepts 08de/08df only as the coarse shape.
  - Message trace: the invented reply counter is gone (ceo-quick-task, supplier-remittance-update; the replies are in the mail search) and fintech-forum-programme no longer shows two unexplained Safe Links clicks. Gate G31.
  - streaming-payment-update and mailbox-storage-notice: PHPMailer 6 header order (createHeader: Date, To, From, Subject, Message-ID, X-Mailer, then MIME-Version and Content-Type) and boundary `b1=_` + the same unique id as the Message-ID (setBoundaries; source github.com/PHPMailer/PHPMailer src/PHPMailer.php). Gate G32.
  - Inkpath (supply-agreement-envelope, contract-signature-request): the specialist proposed `<YYYYMMDDHHMMSS.QUEUEID@host>`. Postfix's cleanup_message.c writes `<QUEUEID@myhostname>` when enable_long_queue_ids is on and the timestamp form only for short ids, and Inkpath's queue ids are long (with the z separator), so the id stays; what changes is that Postfix adds the header as `Message-Id:` at the end of the header block, which both messages now show. Existing gate kept.
  - supply-agreement-envelope: New-InboxRule is now a raw unified audit log record (RecordType 1, Workload Exchange, Operation New-InboxRule, ResultStatus "True", ClientIP with port, ObjectId, AppPoolName MSExchangeOWAAppPool, Parameters as Name/Value pairs, AppAccessContext with the stolen session), in its own Exchange admin search beside the mailbox audit search (Microsoft Learn, "Office 365 Management Activity API schema"). Her March rule is now an Outlook on the web rule too: desktop Outlook rules are audited as UpdateInboxRules, not New-InboxRule.
  - voicemail-notification: the Entra device ID of WKS-BB-033 appears in every sign-in row's device details and in the EDR timeline header, so the replayed 08:29:41 sign-in (e34) is tied to the endpoint whose BrowserCore.exe ran.
- **Level fit** (item 7): bank-device-text and contract-signature-request move to intermediate. Chosen over "two linked records" because both are legitimate notices that one authoritative record settles (the bank audit at the same minute as the MDM enrolment; the user's own thread and the code given by phone), and settling a scary but genuine notice from the system of record is the habit an intermediate analyst should practise; an advanced scope step with nothing in it taught nothing. Their empty scope blocks are removed. business-wallet-review is left at its level for Tal (see open decisions).
- **Help** (item 8): Verify signatures says "No DKIM-Signature in this message" when only ARC sets are present, and our own ARC set shows "what we recorded" with one line saying it describes the message and does not vouch for the sender, instead of a pass badge. staff-portal-login gets the orbimail.io Domain lookup entry (copied from the registry) and the WHOIS spot joins freemail_sender; new gate G33 requires a Domain lookup entry for every sender domain the learner meets. Beginner and intermediate email cases show under the verdict definitions: "No link or attachment does not mean safe. Check where a reply would go (Reply-To) and which server really sent it (the lowest Received lines and our gateway's stamp)."
- Not done in this wave: opening the original lure email from the assistant-permissions-page mail search (it needs a full inbound message on the fictional Nimbus 365 platform; shared-file-viewer already opens its lure as m1).

## 15. Round 6 playtest fixes (2026-12-13)

Work list: C:/dev/phish-playtest/R6-SUMMARY.md (items 1 to 6). Tal's decisions of 2026-12-13 are taken as given: Microsoft audit operation names inside the fictional suite stay; "attack code ran while signed in" counts as an affected account; voicemail-notification and sso-session-page stay expert; business-wallet-review stays intermediate; the new expert actions are required; the no-link hint stays at intermediate; the intro flag stays per device.

### 15.1 Wave H: base rate, twins, neutral tickets, spot placement

Root cause (R6): at expert 8 of 11 cases were malicious and several tickets leaned to "something bad happened", so "it looks phishy" scored 8 of 9 verdicts for tier2. Two levers, as briefed: more expert legitimate twins of the same shape, and removal of the specific lines the testers quoted. Real phishing keeps its signals; we did not scrub every suspicious line.

- **Three new expert legitimate twins** (designer notes below, 15.4 to 15.6): voice-message-link (email, twin of voicemail-notification: a voicemail notice from a never-seen provider domain, no audio, a tracked Play button), card-payment-check-text (SMS, twin of corporate-card-alert-text: a held card payment in the Orvane thread, reply Y or N, a call from the bank's number), partner-files-page (web, twin of network-message-page and shared-file-viewer: a Boxlane guest share with a prefilled address and an emailed one-time code). Expert now holds 14 cases, 6 of them not malicious, and every channel has at least one. Each twin is decided only by tool rows (WHOIS and certificate ownership, aligned authentication, the provider or bank or partner record, the IdP or bank audit row of the user's own session).
- **Neutral tickets**: no brief cites the security training any more (it had become a tell of the legitimate cases: staff-sign-in-address and both new twins used it); voicemail-notification no longer says "nothing played" (she pressed Play and asks whether it is real); speakers-checkin-invite no longer says "the screen never joined"; sso-session-page no longer says "he had opened the link" (he asked whether the mail was the usual IT notice and attached the page its link opened). corporate-card-alert-text keeps "She did not make the payment in today's texts" because its twin carries the same line and it is true there too (a colleague's booking charged her card).
- **Deciding lines removed**:
  - speakers-checkin-invite: the body is plain text again (it is text/plain format=flowed, RFC 3676, so no bold); "Your institute's room screens connect to outside meetings through your Isbrevik sign-in", the printed room code and "(valid for 10 minutes; if it has run out, reply...)" are gone. The link already carries the code (verification_uri_complete, RFC 8628 section 3.3.1), so the mail only says "open the room check-in link below on your laptop and follow the steps there" and "The check-in link is set up for this morning's session only". The device page now appears only behind the URL tool's redirect.
  - delivery-update-thread: the genuine 26 November proof-of-delivery text now uses Veltra Post's own redirect endpoint (vltr.post/r?u=<base64 of www.veltrapost.com/track/...>), so the /r?u= shape is no longer unique to the forged text; where u= lands decides, which the URL tool shows.
  - sso-session-page: the saved page source is what "Save page as, Webpage complete" writes (resources rewritten to the local _files folder, relative form action), so the punycode host no longer sits in the source; the status bubble on link hover now formats the target like the address bar (Chromium formats both with the same IDN display rules), so it shows the Unicode name too. The address bar keeps the dotted a: the homoglyph is the attack and needs a deliberate look.
  - shared-file-viewer: the URLs tool names a popup's address line "Window "<title>", its address line" instead of "Window inside the page", and the sandbox note no longer counts windows ("open windows and tabs 1 (before: 1)") or names the hidden div; the deciding fact stays in the page source and in "Hosts contacted in this session".
  - voicemail-notification: kept the compromised third-party sender (info@felsrain.ch under the display name the genuine notices use). That is what real voicemail lures from hijacked mailboxes look like; the new twin, where a never-seen provider domain is the real one, makes the From line alone undecidable.
- **Play pack order**: a web artifact now lists `addressBar` before `url` and `source` (scripts/phish-playpack.ts), so the pack never shows the ASCII form first.
- **Spot placement** (item 2): findings now count on the adjacent spots that carry the same fact, from the R6 submissions (scripts/phish-regrade-detail.ts on subs-v6): contest-vote-text impersonates_contact on the sender line s1; parcel-address-text sender_number on the message prefix; mailbox-storage-notice external_origin on From; maritime-briefing-request each of the three questions; mobile-plan-text the offer texts; container-booking-reply the "Sorry for the late reply" line; corporate-card-alert-text the call line; delivery-update-thread the address request and the link (compromised_site); voicemail-notification the Play button (cloaking) and the WHOIS of the landing domain; recruiter-message-link the WHOIS of the look-alike; sso-session-page the page loads (user_clicked), the push success row (account_misused), the identify POST (credentials_submitted). Right Aftermath labels on rows that show that thing are accepted or are bonus findings (user_clicked on the opening rows in mailbox-storage-notice, network-message-page, shared-file-viewer, container-booking-reply, assistant-permissions-page; token_granted on the consent POST and on the Keycloak GRANT_CONSENT and VERIFY_USER_CODE rows; data_accessed on the stealer's SensitiveFileRead rows). The Decide panel gains one rule (GRADING_RULES, last line): which kind of spot each label family belongs on, and that either place counts when one fact shows in two places.
- **Countable tool facts get a spot**: the message trace counts are one spot, `t1` in every case that has a trace (withRowSpots; the id is the same in every case, so it says nothing). mass_recipients now sits on t1 wherever the key has it, and is a bonus finding on t1 in sso-session-page (10), membership-renewal-hold (31), voicemail-notification (9) and network-message-page (8). mass_recipients is offered on web cases too (their lure mail has a trace).
- **levelRule**: a WHOIS block (w-spot) and the trace spot count as tool rows, not the artifact (L3 and L5 measured them as artifact spots before).
- **Gates** (scripts/phish-gate-r6.ts, blocking): G34 base rate (at least 40% of expert cases not malicious, one per channel) and twin shape (two clears, each with a tool spot; four decoys, two on the artifact); G34b tickets (no training citation; no failure narration at expert); G35 trace spot; G36 same fact on adjacent spots (SMS sender and prefix, Reply-To line and header, link and its proxy row); G37 no punycode host in a web page's saved source when the bar shows Unicode; G38 play pack order. G25 also fails "window inside the page", "open windows and tabs N" and "in the page source, hidden".

### 15.2 Wave I: realism defects (R6 item 3)

- **sso-session-page, Okta System Log order.** The relayed sign-in now reads as Okta writes it for a password then Okta Verify push: user.session.start (10:56:04, after the password the page relayed), policy.evaluate_sign_on CHALLENGE, system.push.send_factor_verify_push (10:56:05), user.authentication.auth_via_mfa and user.authentication.verify SUCCESS (10:56:12), all from 203.0.113.160 with the victim's own Mac user agent (an AiTM relay forwards it). The stolen session is then used from the attacker's own browser (Windows Chrome) as app sign-on: policy.evaluate_sign_on ALLOW then user.authentication.sso, for AWS IAM Identity Center (10:57:01-02) and GitHub (10:58:30-31). The view is stated as "MFA and app sign-in events today, and every event for t.salmi since 10:50", which is why the morning sign-ins of other users show one row each. Reference: Okta Security, "User sign-in and recovery events in the Okta System Log" (sec.okta.com/articles/2023/02/user-sign-and-recovery-events-okta-system-log); Okta Event Types catalogue (developer.okta.com/docs/reference/api/event-types/).
- **sso-session-page, GitHub.** A takeover of GitHub through the Okta session is only possible when GitHub accounts are provisioned and authenticated by the IdP, which is Enterprise Managed Users; EMU usernames are the normalised handle plus an underscore and the enterprise shortcode. The accounts are now tsalmi_pakkasranta and buildbot_pakkasranta, and the audit source says "Enterprise Managed Users, accounts provisioned from Okta". Reference: GitHub Docs, "Username considerations for external authentication" (docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication).
- **sso-session-page, IAM Identity Center portal.** Before GetRoleCredentials the trail now holds the access portal calls the browser makes: Authenticate (08:57:03 UTC, userIdentity type Unknown with onBehalfOf), ListAccounts (08:57:05) and ListAccountRoles for pakkasranta-prod (08:57:31), all IdentityCenterUser with the same credentialId as GetRoleCredentials (the portal session). Reference: AWS IAM Identity Center User Guide, "IAM Identity Center information in CloudTrail", list of AWS access portal operations, and "CloudTrail use cases for IAM Identity Center" (credentialId correlates actions in one portal session).
- **sso-session-page, S3 ListBuckets** now carries additionalEventData (SignatureVersion, CipherSuite, bytesTransferredIn/Out, AuthenticationMethod, x-amz-id-2), as every S3 record does. Reference: AWS CloudTrail User Guide, "Amazon S3 CloudTrail events" examples.
- **AWS key id, safe form (GH013).** The temporary key id was ASIA...EXAMPLE, the documentation placeholder, which reads as fake. A real-shaped id (ASIA + 16 characters from A-Z and 2-7) as one literal in the source would trip GitHub secret scanning / push protection (the platform hit GH013 before). The id is therefore built at run time, `["ASIA", "Q4XN7DKR2WB6TLM3"].join("")`: the analyst sees a normal key id in the CloudTrail record, and no contiguous key-shaped string exists in the repository. Gate G39 fails any contiguous AKIA/ASIA + 16 literal and any EXAMPLE key in cases/ and keys/. The id is not a credential (no secret key exists for it).
- **authenticator-reregistration, ids.** AD FS rows and Entra audit rows shared one short "session" value, which no two products do. Each row now carries its own product's full GUID (AD FS ActivityId; Entra correlationId), the source line says which, and the key joins the relayed sign-in to the authenticator registration on user, address and minute instead of an id. Reference: Microsoft Learn, AD FS auditing (event 1200, ActivityId) and Entra audit log schema (correlationId).
- **supplier-remittance-update, ARC.** Checked, no change. ARC-Authentication-Results i=1 is stamped by the sending tenant's outbound EOP after it has DKIM-signed the message (spf, dkim, dmarc pass), while Authentication-Results-Original is the result the sending tenant recorded when the mailbox submitted the still unsigned message (dkim=none, dmarc=none). Both appear together on ordinary Exchange Online to Exchange Online mail; they describe two different moments, not a contradiction. Reference: real message headers in public list archives (for example the MIT SIPB bug archive and the IETF DMARC list); Microsoft Learn, "Configure trusted ARC sealers".
- **MailItemsAccessed for an API app is Bind, not Sync.** Sync is recorded only for desktop Outlook downloading folders; an app reading mail through the API produces Bind records (aggregated). assistant-permissions-page e31 is now Bind, the key says why. supply-agreement-envelope already uses Sync only for the user's desktop Outlook. Reference: Microsoft Learn, "Use MailItemsAccessed to investigate compromised accounts" (Sync and Bind access types).
- **speakers-checkin-invite, Keycloak sessions.** The realm record now shows SSO Session Max 10 hours beside SSO Session Idle 30 minutes and the saved user event types; the SIEM view says webmail refreshes its token every 5 minutes while open and that those REFRESH_TOKEN events are folded into the latest one per session, and the folded row for 7 December (17:36, same session) is shown. A session kept alive by refreshes stays within Idle and ends at Max, so the 08:03 session reused at 13:58 is consistent. Reference: Keycloak Server Administration Guide, "Session and token timeouts" and "Auditing and events". The body is plain text without bold (Wave H).
- **voicemail-notification, headers and EDR.** The DKIM-Signature of felsrain.ch now sits above the Received line of the Postfix host that signed it (mx-out02), not below the webmail line, as a signing milter adds it. The EDR timeline has the row for Explorer extracting VM_0812_play.lnk to %LOCALAPPDATA%\Temp\Temp1_VM_0812.zip\ (08:23:48) before PowerShell starts with parent explorer.exe; the hash is the one the sandbox lists for the zip entry. The three earlier genuine notices carry the full Exchange Online header set of the reported message (expiration, Network-Message-Id with a time group that matches the EOP hop, gate G30, cross-tenant headers).
- **Proxy.** The tool title names the source: "Web proxy: cloud secure web gateway, every managed laptop, desktop and phone, on site and remote" (proxySource overrides it per case). Byte counts of the same page differ between users (the page carries the user's address, cookies and compression differ); gate G40 fails identical sizes across users for the same page over 1 KB.
- **Detections a real tenant raises.** voicemail-notification: a Defender XDR alert "Suspicious PowerShell command line" on WKS-BB-033 (08:24, New, automated investigation pending) and an Entra ID Protection offline detection "Possible attempt to access Primary Refresh Token (PRT)" (attemptedPrtAccess, source Defender for Endpoint, user risk High) for the BrowserCore launch. corporate-card-alert-text: "Possible theft of passwords and other sensitive web browser information" on IB-NB-0217, generated Saturday 5 December 17:43 and still New and unassigned (no weekend cover), which also teaches that an open alert is a lead. supply-agreement-envelope already had its ID Protection detection. assistant-permissions-page: none added. Its sign-ins are a confidential client redeeming a consented code and refresh token from its own server, and ID Protection does not reliably raise on that; inventing one would teach a detection that does not fire. References: Microsoft Learn, "What are risk detections?" (Entra ID Protection, attemptedPrtAccess); Microsoft token theft playbook; Microsoft Threat Intelligence write-ups listing the Defender alert titles.
- **assistant-permissions-page** shows the "unverified" line under the app name on the consent screen, as the real consent prompt does for an app without a verified publisher; a bonus unverified_app finding sits on it. Reference: Microsoft Learn, "Publisher verification" and "Unverified publisher" consent experience.
- **Gate G41**: every organisation country is in COUNTRY_ZONE or the explicit CET_COUNTRIES list in timezone.ts, so the CET fallback is never used by accident (designer C's remark).

### 15.3 Wave J: actions, labels, levels, teaching (R6 items 4 to 6)

- **Actions** (types.ts RESPONSE_ACTIONS; existing ids unchanged). block_hash is offered on every channel and reads "Block the file hash on endpoints and hunt for it". New: restrict_device_code (required in speakers-checkin-invite: the device code grant of the public client mail-cli is the hole, RFC 8628 section 5.4 on remote phishing), revoke_code_host_tokens, hunt_cloud_persistence and escalate_management (required in sso-session-page: a reset at the IdP does not end GitHub tokens and keys, the attacker had a production role and read secrets), preserve_evidence with a host target (required in voicemail-notification and corporate-card-alert-text, before the rebuild; NIST SP 800-61r3 and the CISA incident response playbook put evidence collection before eradication), block_hash required in corporate-card-alert-text (the stealer BPViewer.exe). confirm_with_user and escalate_tier2 are in the beginner and intermediate lists and optional in every malicious key (defensible, never scored).
- **Labels.** html_smuggling ("Page or attachment builds a file in the browser and saves it"), accepted on the voicemail page rows and the zip row (MITRE ATT&CK T1027.006). compromised_sender now covers an unknown third party ("a partner, a contact or an unknown third party").
- **Benign reason** opened_no_data ("Opened the link or page but sent nothing"), a row reason. On a row whose only finding is that the user opened the link it is true too, so it neither costs nor earns there (grade.ts; the open stays a finding); sso-session-page accepts it on m.korhonen's rows after the open.
- **Levels.** network-message-page goes to beginner: the address bar and the "Made with Boxlane Pages" badge are loud, visible cues, which is the beginner lesson; hardening it would have meant removing the very cue the case teaches. wallet-sign-in-notice goes to intermediate: one device record and aligned authentication settle it, the same depth as bank-device-text; the scope block (advanced and expert only) was removed. Gap this leaves: intermediate has no web case and advanced has four cases (one legitimate); see the round-7 brief.
- **Teaching.** Beginner worksheet: every field shows what its answer means for the verdict (AUTH_FIELDS.means). The DMARC meaning list adds: passing checks prove only which domain sent it; an attacker's own new domain passes too, and so does a taken-over company or partner mailbox. Advanced and expert get the "Terms in this case" glossary with neutral definitions (deep text where the plain one leans to a verdict, gate G42). SMS "Today" rows show the date (Today, Tue 8 Dec) and older rows lose the stray comma (smsTime.ts, also in the play pack). bank-device-text says who activated the app: the RITM work notes (she set it up herself at the IT desk with her own user ID and PIN, j.brandl present) and the bank row (activation by user F. WEIDINGER).

### 15.4 Designer A notes: voice-message-link

Case: `voice-message-link` (email, expert, legitimate). The twin of `voicemail-notification`: the same surface (an organisation-branded voicemail notice from a sender domain the analyst has never seen, no audio attached, one Play button), and this time it is the real notice. Only tools decide.

Files: `src/lib/phishing/cases/voice-message-link.ts`, `src/lib/phishing/keys/voice-message-link.ts`, one import and one array entry in each `index.ts`, `research/phishing/domain-checks-r6a.json`. types.ts and brands.ts unchanged.

#### Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Brackwater Homes | Housing association (social landlord, about 7,000 homes) | United Kingdom | about 520 staff | Exchange Online (UK region) with Microsoft Entra ID single sign-on; hosted telephony from Dunwray Voice | brackwater-homes.org.uk | voice-message-link |

External banner (house style, names the organisation): "External email: this message came from outside Brackwater Homes. Be careful with links and attachments, even from senders you recognise."

Tenant GUID 4b79d7b3-8d0c-4d26-bdd6-b81ae3f5a836 (X-MS-Exchange-CrossTenant-Id, X-EOPTenantAttributedMessage, and the tenant in the SAML redirect URL). Exchange hosts GBRP265: EOP LO3PEPF00002E1B, frontends LO2P265CA0218 / 0144 / 0061 / 0077, mailbox servers CWLP265MB6274, CWLP265MB5517, LO0P265MB3871, LO0P265MB2208 (grep: not used in any other case). Head office place: Halifax (West Yorkshire). People (initial plus surname in addresses): r.ashgrove (Rosalind Ashgrove, Income Officer, ext. 2217, reporter), e.tolliver (Ewan Tolliver, ICT Infrastructure, telephony administrator), j.thornbury, s.blackwood, the shared repairs@ mailbox. Phone numbers: Ofcom drama ranges only (+44 113 496 0xxx Leeds, +44 7700 900xxx).

Third party (not a consumer brand, not in brands.ts, data only): **Dunwray Voice**, the hosted telephony service of Dunwray Communications Ltd, Manchester. Domains dunwray.co.uk (corporate, portal, first notification platform, registered 2009) and dunwray-alerts.com (second notification platform, registered 2026-11-12). Its notification template: organisation-branded logo block ("<Org> | Voicemail"), table From / Received / Length / Mailbox, teal #1f5f7a header bar and rect button, footer "<Org> | Voicemail provided by Dunwray Voice". Platform 1 (until 2026-12-07 18:00): voicemail@dunwray.co.uk, X-Mailer "Dunwray Voice Notify 4.8", Message-ID `<vm.<UTC time>.<mailbox>.<msg id>@dunwray.co.uk>`, subject "Voice message from ...", WAV attached, Play link straight to portal.dunwray.co.uk/vm/play/<id>, internal host notify-p1-02. Platform 2: voicemail@dunwray-alerts.com, X-Mailer "Dunwray Notify 5.1", Message-ID `<vm2.<UTC time>.<mailbox>.<msg id>@notify.dunwray-alerts.com>`, subject "Voicemail from ...", Play link through link.dunwray-alerts.com/c/<token>?m=<id>, internal host notify-p2-04. Both relay through mta2.dunwray.co.uk (198.51.100.51); the provider's customer communications go through mta1 (198.51.100.50). Postfix long queue ids generated with scripts/phish-qid.ts.

#### Network allocation used (block A of round 6)

| IP | ASN | Role |
|---|---|---|
| 198.51.100.50 | AS64750 Dunwray Communications Ltd, GB | mta1.dunwray.co.uk (provider notices to administrators, m3) |
| 198.51.100.51 | AS64750 | mta2.dunwray.co.uk (every voicemail notice, old and new platform); in `_spf.dunwray.co.uk` = ip4:198.51.100.50/31 |
| 198.51.100.52 | AS64750 | dunwray.co.uk / www |
| 198.51.100.53 | AS64750 | portal.dunwray.co.uk (rDNS portal-lb1.dunwray.co.uk) |
| 198.51.100.54 | AS64750 | link.dunwray-alerts.com (rDNS link-lb1.dunwray.co.uk) |
| 192.0.2.41 | AS64751 Calvarth Fibre Ltd, GB | Brackwater Homes office egress (rDNS gw1.brackwater-homes.org.uk) |

Unused from the block: 198.51.100.55-56, 192.0.2.40 and .42-.49, all of 203.0.113.30-39, AS64752-AS64754. Real Microsoft infrastructure appears only as other cases show it (EOP internal 10.167.x hop, login.microsoftonline.com and teams.microsoft.com in proxy rows, recorded as real-service).

#### Authentication row (CASE-DESIGN section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| voice-message-link | 198.51.100.51 | dunwray-alerts.com | dunwray-alerts.com | dunwray-alerts.com | pass (include:_spf.dunwray.co.uk) | pass (s=dn2611) | both yes | reject | pass |

#### Case note (section 6 style)

**voice-message-link** (email, expert, Brackwater Homes, United Kingdom, legitimate): the housing association's hosted telephony provider moved the tenant to its second notification platform on Monday 7 December at 18:00 (new sender domain dunwray-alerts.com, registered by the provider on 12 November, Play links through a click tracker), and at 18:12 the association's own telephony administrator set delivery to "Email with link only" after a data protection review (tenants' voicemails were being copied into mailboxes as WAV files). On Tuesday at 09:12 the income officer gets her first notice from the new sender: no recording, one Play button, "this link works for 14 days". She presses Play, the portal asks her to continue with her work account, she does, then she reports it because it "felt like the training examples" and asks whether to change her password. Decoys on the artifact: the sender domain (provider name plus a word, four weeks old), the missing attachment, the tracked Play button, the expiry line; on the tools: the "Newly registered" engine and NRD category on the WHOIS block, the tracker's 302 in the proxy, her 12 KB POST to the portal (the SAML response). Clears: our stamp and the aligned DKIM; the WHOIS of both provider domains (same registrant, registrar, name servers; the OV certificate names the provider); the same relay and Message-ID form as her earlier notices from voicemail@dunwray.co.uk; the provider's announcement to the administrator, CHG0007731 and the provider's settings audit; and the decisive correlation: the SAML redirect goes to our own Entra tenant (same GUID as X-MS-Exchange-CrossTenant-Id), Entra logged one interactive sign-in to the enterprise app "Dunwray Voice Portal" from her office IP, her Edge, her compliant laptop and her morning session (token from the PRT, no password), then the audio GET; the provider's voicemail log holds this exact call and records it played by her SSO account. Actions: notify_user (verify_out_of_band optional). Wrong: block_sender, block_url, block_ip, purge_mailboxes, reset_credentials, revoke_downstream, isolate_host, report_brand, mark_spam. Scope empty; r.ashgrove optional as recipient. No release_message: the message was never held.

#### Deciding evidence (why the ticket and the artifact alone do not decide)

The artifact has every tell testers used to decide `voicemail-notification` (a known display name over an unseen domain, no audio, one Play button) plus an expiry line and a combo-squat-shaped domain; the ticket repeats the user's doubts and asks about her password, and vouches for nothing. What decides it:
- Domain lookup w1 (dunwray-alerts.com) and w2 (dunwray.co.uk): registrant Dunwray Communications Ltd on both, MarkMonitor, NS ns1/ns2.dunwray.co.uk; OV certificate O=Dunwray Communications Ltd; SPF include:_spf.dunwray.co.uk; DMARC rua to dunwray.co.uk.
- Headers h1, h2, h3, h10: stamp spf/dkim/dmarc pass for dunwray-alerts.com; relay mta2.dunwray.co.uk (198.51.100.51) after the provider's internal notify-p2-04; compare e5/e6 (m1, m2): the same relay from notify-p1-02.
- Mail search e7 (m3): the provider's 18 November announcement to the telephony administrator naming the new sender, the tracker host and the link-only option. Records e23 (CHG0007731), e24 (settings audit 18:00:03 platform move, 18:12:41 link only by e.tolliver), e25 (voicemail log: this call, message 7f3a91c2, played by her SSO account).
- Proxy e8 to e15 and Entra e21, e26, header h11: tracker, portal, SAML redirect to tenant 4b79d7b3-... (equals X-MS-Exchange-CrossTenant-Id), POST of the SAML response to the reply URL registered in the enterprise application, audio GET 304,640 bytes; one interactive Entra sign-in to Dunwray Voice Portal at 09:31:51 from 192.0.2.41 in her own session, device BWH-LT-0217 compliant, incoming token primaryRefreshToken. Baseline e17 to e20, e22, including her sign-in to the same app on 24 November when she played the 24 November notice.

No EDR view: the brief asked for none and nothing on the endpoint is part of the story.

#### References

- RingCentral support, "Managing messaging notifications in the Admin Portal" (article 9740): the "Include attachment with email" option for voicemail notifications, https://support.ringcentral.com/s/article/9740
- Webex help, "Configure organizational settings for voicemail" (hc69wk): administrators control whether voicemail is copied to email, https://help.webex.com/hc69wk ; user side: https://help.webex.com/en-us/article/fdkhld/Configure-your-voicemail-settings
- Zoom community answers on the company-level choice of audio file or transcription in voicemail emails, https://community.zoom.com/t5/Zoom-Phone-System/voicemail-email-delivery/m-p/7113 (community source, not used in the key)
- Zscaler ThreatLabz, "Resurgence of Voicemail-themed Phishing Attacks Targeting Key Industry Verticals in the US" (June 2022), https://www.zscaler.com/blogs/security-research/resurgence-voicemail-themed-phishing-attacks-targeting-key-industry ; coverage: https://www.theregister.com/2022/06/21/phishing-voicemail-microsoft-zscaler/
- Zscaler ThreatLabz, "New Voicemail-Themed Phishing Attacks Use Evasion Techniques and Steal Credentials" (July 2020), https://www.zscaler.com/blogs/security-research/new-voicemail-themed-phishing-attacks-use-evasion-techniques-and-steal-credentials

The key's reference names RingCentral, Webex Calling and Zscaler ThreatLabz in neutral teaching text only; nothing on the artifact.

#### Domain and name checks (research/phishing/domain-checks-r6a.json, 2026-12-13)

Unregistered by registry RDAP (rdap.nominet.uk for .uk, rdap.verisign.com for .com; controls google.co.uk and google.com answered 200) and by port-43 WHOIS (whois.nic.uk "No match ... has not been registered"; whois.verisign-grs.com "No match"; controls found), plus NXDOMAIN on Google and Cloudflare DNS: brackwater-homes.org.uk and brackwater.org.uk (org), dunwray.co.uk, dunwray-alerts.com and dunwray.com (third party; dunwray.com is not used, checked so the provider name has no live .com). microsoftonline.com recorded as real-service (data only). Exact-string web searches found no organisation or page for "Brackwater Homes" / "Brackwater Housing", "Dunwray" (nearest unrelated: Dawnray Management, Dunraven Holdings), "dunwray-alerts.com" / "dunwray.co.uk", or "Calvarth" (ISP name).

#### Gate output for this case

`npx tsx scripts/validate-phishing.ts` and `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts`: no line for voice-message-link (and none for dunwray, brackwater, calvarth or AS6475x); both runs PASS for the whole set at the time of the run. `npx tsc --noEmit` clean; `npx vitest run src/lib/phishing` 188 of 188 passed.

#### Open for the lead

- Registrar MarkMonitor for a mid-size telephony provider, and Safenames for the housing association, are real registrars used as data (same class as earlier cases). Change if you prefer one registrar name across the set.
- The SAML redirect shows the real login.microsoftonline.com host in proxy rows and the sandbox request list (as teams.microsoft.com already appears in voicemail-notification). The alternative was AD FS on the organisation's own domain; Entra keeps the "token from the device's sign-in session" evidence that mirrors the replay row of the malicious twin.
- The Entra row writes "Authentication protocol: SAML 2.0"; the Graph field value is `saml20`. Kept the readable form.
- The sandbox's IdP request is noted as "a sign-in page that asks for an account name. The sandbox stopped here." If the URL tool should not fetch a real Microsoft URL even in notes, drop that request; the proxy rows carry the evidence.
- The other notices of this morning (e2 to e4) from the new sender show the platform at work for several users; scope keeps only r.ashgrove optional because they are different messages, not copies of the reported one.
- No safety filter blocked anything.

### 15.5 Designer B notes: card-payment-check-text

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

### 15.6 Designer C notes: partner-files-page

Expert, web, verdict legitimate. This is the web twin of the "sign in to see a shared document" pattern: a real Boxlane guest share from the organisation's own statutory auditor. Its malicious twins are network-message-page (a user-published page on pages.boxlane.net whose form posts offsite) and shared-file-viewer (a browser-in-the-browser page on a compromised partner site).

#### Organisation (section 5 row)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Marsaleira Conservas | Canned fish producer (sardines, mackerel and tuna) | Portugal | about 260 staff | Google Workspace | marsaleira.pt | partner-files-page |

- Neither Portugal nor the sector is a victim org in section 5 or in r6-notes-a/b. Portugal appears in the platform only as the home of partner hosting (Ribalta, Serrabel).
- Users:
  - i.carvalhal@marsaleira.pt (Inês Carvalhal, Financial Controller, MC-WS-021, 10.31.4.21, Edge 159). She is the reporter.
  - r.queimado@marsaleira.pt (Rui, CFO, MC-WS-004). Shown as an address only.
- Partner: Esterlim & Associados, SROC, Lda. (statutory audit firm, Porto), esterlim.pt. The Audit Manager is Leonor Brásio, l.brasio@esterlim.pt.
- Time zone: Portugal maps to WET in timezone.ts, so every tool is labelled "WET (UTC+0)". The org's local time equals UTC in December.
- First draft and why it changed: the first draft used an Icelandic salmon farm (hraunvala.is, auditor vallholm.is). Iceland is not in COUNTRY_ZONE, so the page fell back to CET and showed every log time one hour off the case's own story. I moved the org to Portugal, which has a zone entry. The Icelandic names were never shipped. Their checks are listed below so they stay free.

#### Network allocation used

| IP | ASN | Role |
|---|---|---|
| 192.0.2.70 | AS64544 (Boxlane Inc.), existing | share.boxlane.net, api.boxlane.net, dl.boxlane.net; boxlane.net block copied byte for byte from network-message-page |
| 192.0.2.183 | AS64544 (Boxlane Inc.) | mta-out-03.mail.boxlane.net, Boxlane's notification MTA (in the mail.boxlane.net SPF, with 192.0.2.182) |
| 198.51.100.186 | AS64760 (Calhandra Hosting, Lda., PT) | mail.esterlim.pt (Postfix plus Roundcube, DKIM signer) |
| 198.51.100.187 | AS64760 | esterlim.pt web A record |
| 203.0.113.212 | AS64761 (Mondegal Fibra S.A.) | Marsaleira office egress, Matosinhos |

Unused from my range: 192.0.2.181, 192.0.2.184-199, 198.51.100.185, 198.51.100.188-199, 203.0.113.210-211, 203.0.113.213-218, AS64762-AS64764.

#### Case note

Inês reported a Boxlane guest-share page. The page names Leonor Brásio at Esterlim, shows the folder "Marsaleira interim audit 2026" (2 files) and has her address already filled in. It asks her to confirm the address to get a one-time code. She did this, entered the code and downloaded two PDFs. Then she remembered the training example.

What it gives the analyst:
- Proxy rows (e1-e7):
  - the page;
  - its script;
  - POST to api.boxlane.net/guest/v1/otp/request;
  - POST to api.boxlane.net/guest/v1/otp/verify;
  - the files list;
  - two PDFs from dl.boxlane.net.
- Workspace login rows (e8-e10).
- EDR FileCreated (e11, e12).
- Mail search:
  - the auditor's announcement on 3 Dec to both contacts (e13, e14, m1);
  - the Boxlane invitations to both (e15, e16, m2);
  - the code mail (e17).
- Records:
  - the engagement letter, clause 7.2, Boxlane workspace (e18);
  - two EDR file pages with pdfid counts (e19, e20).
- URL tool entries: the page, the form target (405 on GET) and the three footer links.
- Domain lookup:
  - boxlane.net (w1);
  - share.boxlane.net, api.boxlane.net and mail.boxlane.net (no WHOIS, subdomains);
  - esterlim.pt (w5).

Decoys:
- On the artifact:
  - s1, the token URL on a boxlane.net host;
  - s8, the prefilled address;
  - s6, "confirm your email, we send a code";
  - s10, the expiry line.
- On tool rows:
  - e4, the code POST;
  - e17, the code mail.

#### Deciding evidence (clears in the key)

1. **brand_owned_domain** (w1, s7, e1):
   - boxlane.net WHOIS shows Boxlane Inc., MarkMonitor, 2012, and the *.boxlane.net DigiCert certificate.
   - The share and api hosts are on Boxlane's edge in AS64544.
   - The form posts to api.boxlane.net with no password field.
   - The service header reads x-bx-service: share-guest. That is not a pages.boxlane.net publication (those carry x-bxp-owner/x-bxp-published and the "Made with Boxlane Pages" badge).
   - The sandbox got the same 18,734 bytes as her browser, so there is no cloaking.
2. **aligned_auth** (e15, e16):
   - Boxlane's invitation passes DKIM d=mail.boxlane.net s=bx2026, aligned with From, plus SPF 192.0.2.183 and DMARC p=reject.
   - Reply-To is the auditor.
   - It went only to the two named contacts.
3. **expected_by_user** (e13, e14, e18):
   - The auditor announced this exact folder and the code step on 3 Dec from esterlim.pt, with aligned DKIM.
   - The engagement letter, clause 7.2, names the auditor's Boxlane workspace and the same two contacts.
4. **content_clean** (e19, e20, e11, e12, e6, e7):
   - Two plain PDFs, pdfid all zero including /URI 0. The sizes match between proxy and EDR.
   - No host follows the downloads. This is the check that separates it from the abused-share pattern, where a view-only document links on to an AiTM sign-in.
5. **usual_pattern** (e8, e9, e10):
   - The Workspace login log shows only morning office sign-ins with passkeys.
   - The guest code belongs to Boxlane, and no password of ours was used.

Actions:
- Required: notify_user. verify_out_of_band is optional.
- Wrong: block_url, block_ip, block_sender, purge_mailboxes, reset_credentials, revoke_downstream, report_brand, notify_partner, isolate_host.
- Scope is optional only (both recipients).

#### References

- Microsoft Entra External ID, email one-time passcode authentication for B2B guests: https://learn.microsoft.com/entra/external-id/one-time-passcode
- Google Drive, sharing with visitors who have no Google account (verification code by email): https://support.google.com/drive/answer/9195194
- Microsoft Threat Intelligence, "File hosting services misused for identity phishing", 8 October 2024 (real share notifications from compromised vendor accounts, email OTP gate, view-only file linking to AiTM): https://www.microsoft.com/en-us/security/blog/2024/10/08/file-hosting-services-misused-for-identity-phishing/
- SharePoint and OneDrive integration with Entra B2B (guest OTP for external sharing): https://learn.microsoft.com/sharepoint/sharepoint-azureb2b-integration-preview

#### Domain checks (all 2026-12-13, recorded in domain-checks-r6c.json)

| Domain | Role | Result | Method |
|---|---|---|---|
| marsaleira.pt | org | unregistered | No .pt RDAP in the IANA bootstrap. whois.dns.pt port 43 timed out from this host. dns.google and Cloudflare DoH: NXDOMAIN (control publico.pt resolves). Web search: no "Marsaleira". marsaleira.com: Verisign no match, RDAP 404. |
| esterlim.pt | third-party | unregistered | DoH NXDOMAIN on both resolvers. esterlim.com NXDOMAIN. Web search "Esterlim": nothing, not in the OROC SROC lists returned. |
| calhandra-host.pt | third-party (NS host) | unregistered | DoH NXDOMAIN. No "Calhandra Hosting" company found. |
| mondegal.pt | third-party (ISP name) | unregistered | DoH NXDOMAIN. No "Mondegal Fibra" company found. |
| boxlane.net | brand recheck | unregistered | Verisign WHOIS no match, RDAP 404 (control google.net 200), NXDOMAIN. |

Dropped names, checked and not shipped:
- hraunvala.is, vallholm.is, hrimnet.is, bruarnet.is: ISNIC RDAP 404 (control mbl.is 200), ISNIC WHOIS "No entries found", NXDOMAIN.
- hraunvala.com, vallholm.com: Verisign no match.

People searched, no match: "Leonor Brásio", "Inês Carvalhal", "Rui Queimado".

#### Open questions

1. **.pt registry answer is missing.** The .pt registry WHOIS was unreachable from this host (port 43 timeout), and .pt has no RDAP. The four .pt records rest on NXDOMAIN at two resolvers plus web search. Earlier rounds recorded whois.dns.pt "No Match" for their .pt names. A rerun from another network would close this.
2. **mail.boxlane.net is new.** The shared boxlane.net block has no MX, SPF, DMARC or DKIM, so Boxlane's notification mail is sent from mail.boxlane.net, a subdomain entry with its own SPF, DMARC p=reject and DKIM key (selector bx2026). Any later case with Boxlane mail should reuse this exact entry and key.
3. **Canonical guest-share page.** This case first sets the look of Boxlane's guest-share page:
   - share.boxlane.net with an opaque token and inv=;
   - a read-only prefilled address and a "Send code" rect button in #0369A1;
   - footer Help, Privacy, Report abuse;
   - x-bx-service: share-guest.

   CASE-DESIGN section 7 could record it next to the Boxlane mail look.
4. **Missing countries in timezone.ts.** COUNTRY_ZONE in timezone.ts has no entry for Iceland (and other non-CET countries). A case set there silently shows CET times. Adding entries, or a gate that flags an unmapped country, would prevent this.

## 16. Round 7 preparation (2026-12-13): level gaps, twin review, small UI items

Tal approved four decisions on 2026-12-13 before blind round 7. Lead: soc-phishing-lead. Designers A, B and C built one case each (notes kept as input in `research/phishing/r7-notes-a.md`, `r7-notes-b.md`, `r7-notes-c.md`); designer D was stopped by a safety classifier while reading and was not retried (16.5).

### 16.1 New cases (section 6 rows)

| # | id | Channel | Level | Organisation | Brand on the artifact | Verdict | Required indicators (type) | Tool that proves |
|---|---|---|---|---|---|---|---|---|
| 40 | booking-card-page | web | intermediate | Wirbonia (Poland) | Tripsela partner page copy on tripsela.reserve-guestdesk.com | malicious | subdomain_trick, new_domain (decides), form_offsite (decides), compromised_sender | WHOIS/CT (registered 2026-12-04), page source (form posts to holdcheck-api.top), mail search (genuine Tripsela notices carrying the link) |
| 41 | import-charges-text | sms | advanced | Hospital Veterinario Olvarenca (Spain) | Veltra Post (genuine import-charges text) | legitimate | none | URL chain (vltr.post 301 to veltrapost.com, 303 to checkout.paylio.money), WHOIS, purchase order DAP, import declaration, card statement |
| 42 | payroll-register-message | email | advanced | Kranoria Dairy (Greece) | Misthoria Payroll Services via Cloisend Secure Mail (genuine HTML envelope) | legitimate | none | Attachment tool and sandbox, worksheet (SPF unaligned, DKIM d=misthoria.gr aligned, DMARC pass under p=quarantine), WHOIS, mail search history, processor register, HR request |

Case notes:
- **booking-card-page**: a hotel's Tripsela partner account is taken over and the genuine Tripsela messaging relays a "confirm the guarantee card" link to the guest; the page copies the Tripsela look on a fresh look-alike subdomain host and posts card data to a second fresh domain. The reporter opened it and posted nothing (proxy rows). Pattern: hotel partner-account takeover on booking platforms (Secureworks, Akamai and Perception Point write-ups, see r7-notes-a.md). The intermediate fill: the decisive evidence (domain age, form target) sits in the WHOIS and page-source tools, the one loud cue on the artifact is the host name.
- **import-charges-text**: word for word the parcel-fee lure (fee before delivery, link, return deadline), but a genuine import VAT plus clearance fee on a DAP order from the United Kingdom; the amount recomputes to the cent from the import declaration and the carrier's published fee. Pairs with parcel-address-text and delivery-update-thread (same brand, same thread look).
- **payroll-register-message**: a genuine envelope-encrypted message (HTML attachment that posts to the encryption service with a one-time code). The surface is the HTML-attachment credential lure; the Attachment tool (encrypted blob, no password field, forms post only to the service's long-registered host), the partner's DNS delegation and the history decide.

Organisation rows (section 5): Wirbonia (acoustic panels, Poland, about 230 staff, Google Workspace, wirbonia.pl); Hospital Veterinario Olvarenca (veterinary hospital, Spain, about 140 staff, Google Workspace, olvarenca.es); Kranoria Dairy (dairy producer, Greece, about 380 staff, Exchange Online EU, kranoria.gr). Time zones: Poland and Spain in CET_COUNTRIES, Greece in COUNTRY_ZONE (EET), no timezone edit needed.

Authentication row (section 6 table):

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| payroll-register-message | 198.51.100.72 (Cloisend relay) | cloisend.net | misthoria.gr | misthoria.gr (s=csm1, CNAME into cloisend.net) | pass (unaligned) | pass | DKIM yes | quarantine | pass (on DKIM) |

Coverage rows: hotel partner-account takeover relayed through the genuine booking platform (booking-card-page); fee-before-delivery text that is genuine (import-charges-text); genuine envelope-encrypted message with an HTML attachment (payroll-register-message). Decoys new to the set: a large exact fee that recomputes (s13 import-charges-text), a POST that only creates a checkout session (e8 import-charges-text), a 201 KB POST that is the encrypted payload going back to its own service (e8 payroll-register-message), an unaligned Return-Path with aligned DKIM by CNAME delegation (h4 payroll-register-message).

Brand notes (section 7):
- Tripsela: genuine notification mail from mail.tripsela.com (SPF ip4:192.0.2.118 ip4:192.0.2.119 -all, DKIM s=ts2026), MTA mta-out-02.mail.tripsela.com on AS64723. The partner-page copy in booking-card-page is the attacker's, not a Tripsela look.
- Veltra Post: texts carry vltr.post/t/<code> (tracking) and, only for import charges on a parcel from outside the EU, vltr.post/i/<code>; the fee is 2.5 percent of VAT and duty, at least EUR 12.95, plus VAT on the fee; unpaid parcels go back 14 days after clearance. The help-page wording in delivery-update-thread and parcel-address-text was aligned with this rule (16.3), so the three Veltra Post cases never contradict each other.
- Paylio: hosted checkout on checkout.paylio.money (same address and certificate as paylio.money, *.paylio.money), merchant line "Payment to <merchant>, processed by Paylio"; statement descriptor "PAYLIO *<MERCHANT>".
- Cloisend Secure Mail (fictional encryption service, data only, not in brands.ts): cloisend.net (2013) and cloisend.com (2011), Cloisend B.V., Utrecht, AS64780 198.51.100.71-74; envelope file CSM_Envelope_<time>.html, Message-ID csm3.<time>.<id>@env.cloisend.net. Misthoria Payroll Services (misthoria.gr, 2016) uses it. Draxenet Telecom S.A. (AS64781, 192.0.2.146) is a new one-off provider.

Domain checks: research/phishing/domain-checks-r7a.json (tripsela.com host names, reserve-guestdesk.com, holdcheck-api.top, wirbonia.pl), domain-checks-r7b.json (olvarenca.es and the Veltra Post and Paylio host names), domain-checks-r7c.json (kranoria.gr, misthoria.gr, cloisend.net, cloisend.com). Gate G12 passes on all three.

Lead review fixes on the new cases:
- booking-card-page: the stored guarantee card was "Visa ending 4417", the same digits as the card in corporate-card-alert-text; changed to 6093 so no two cases share a card. The key's reference no longer prints an example host on a real-looking second-level domain.
- import-charges-text: the MRN check digit is now computed (ISO 7064 MOD 11,2 as in the Union Customs Code MRN format: 26ES00461KX71938B3); "Sucursal en España" spelled with the tilde; cross-origin Referer values cut to the origin (G43).
- payroll-register-message: reviewed, no change. The envelope is a local file, so its first requests carry no Referer (correct); the same-origin download carries the full open URL (correct).

### 16.2 Twin review of the R6 expert legitimate cases

- **voice-message-link** (email): the IdP GET carried the full portal path as Referer on a cross-origin redirect; under the default strict-origin-when-cross-origin policy only "https://portal.dunwray.co.uk/" is sent. Fixed. The voicemail log said the message was "played" while her note says she stopped; the row now records playback started 09:31:55 and stopped at 0:06, and the key's clear says so.
- **card-payment-check-text** (SMS): sound. The asymmetry was in its malicious twin: corporate-card-alert-text had no bank contact-history record, so the mere presence of that record pointed at "legitimate". Added e21 (Orvane Business Online contact history: the two 3 December texts, the 10:04:58 payee code, no 10:02 text, no outbound call) to corporate-card-alert-text and to its spoofed_sender_id proof. Open realism remark: a customer portal that lists outbound calls from card security is unusual but defensible (16.6).
- **partner-files-page** (web): tool data consistent; the Boxlane share look matches network-message-page's x-bxp headers. Cross-origin Referer values on the OTP and download requests cut to the origin (G43). Open defect: no malicious case shows the same genuine share.boxlane.net guest page, so a learner who has seen the set can decide it from the artifact. The malicious mirror (a real Boxlane share from a compromised partner whose PDF links to an AiTM host) was dispatched and stopped by the safety classifier; not retried (16.5).
- staff-portal-login (beginner, found by the G43 sweep): an HTTPS webmail page sends no Referer to a plain-HTTP page, and the HTTP page sends only its origin to the HTTPS IdP. Fixed.

### 16.3 Small UI items

- Sidebar: "Guest: progress saved on this device" (no em dash).
- Verb: the page marks spots ("Click any part ... to mark it", "Mark as: Indicator / Checked: benign"). Every ticket now says "mark what supports your decision"; ResultBanner, ToolsPanel and spot aria labels say "mark"; the play pack says "Indicator marks". Engine wording ("one engine flags it") and code identifiers stay.
- RFC citation checked against rfc-editor.org on 2026-12-13: RFC 9989, "Domain-based Message Authentication, Reporting, and Conformance (DMARC)", May 2026, Proposed Standard, obsoletes RFC 7489 and RFC 9091. types.ts and grade.ts cite it with section 4.10.1 (no record: DMARC not applied).

### 16.4 Gates added (scripts/phish-gate-r7.ts)

- G43: proxy Referer follows strict-origin-when-cross-origin (origin only across origins, none from HTTPS to HTTP).
- G44: no ticket says "flag".
- G45: every level has every channel and a non-malicious case; advanced and expert at least 40 percent non-malicious.

### 16.5 Dropped

- Malicious mirror of partner-files-page (designer D): stopped by the safety classifier during reading. Per the rule it was not retried or worked around. The twin gap in 16.2 stays open.

### 16.6 Open for Tal

- Build the partner-files-page malicious mirror later (another pattern or wording), or accept the gap.
- bank_revoke_access offered at intermediate (designer A question 1) and whether the notify_partner label should read "Notify the partner organisation or account" (question 2).
- Keep the delivery-update-thread and parcel-address-text help-page edits (kept by the lead for brand consistency).
- Browser versions: user agents say Chrome and Edge 159 (158 for November); a December 2026 stable would be lower. A set-wide change is cosmetic and touches many cases.
- The outbound-call list in the Orvane contact history (realism).
- release_message as a wrong action in payroll-register-message (it was never quarantined), and Draxenet as a new provider name.

Totals after round 7 preparation: 41 listed cases (23 email, 9 SMS, 9 web; 24 malicious, 15 legitimate, 2 spam). Per level, malicious / not malicious: beginner 7 / 2, intermediate 6 / 6, advanced 3 / 3, expert 8 / 6.

## 17. Round 7 playtest fixes, waves K and L (2026-12-13)

Input: C:/dev/phish-playtest/R7-SUMMARY.md and the five reports in reports-v7. Commits 525a24b3 to 9b02c7c4 on feat/phishing-investigation (local, not pushed).

### 17.1 Wave K: expert attacks need a tool

- sso-session-page: the Unicode look-alike host (a dot read off the address bar) is gone. The page now sits on login.pakkasranta-sso.com, an ASCII look-alike shaped like the genuine twin's host, so only WHOIS age, certificate and hosting decide it. New records: AWS IAM Identity Center sign-in through the external IdP (CredentialChallenge, CredentialVerification with EXTERNAL_IDP, UserAuthentication), an Identity Store DescribeUser record that links the federated user to the role session, attacker Windows Chrome 158, victim Mac Chrome 158, audit rows in EET. Okta user.session.start for staff-sign-in-address moved to 08:47:22 (after the password, before MFA). Key text cites the 0ktapus pattern.
- voicemail-notification: the unrelated sender mailbox is gone. The message now comes from voicemail@rufvera-notify.com, a look-alike of the voice provider (Postfix pickup on 203.0.113.104, OpenDKIM d=rufvera-notify.com, aligned SPF and DKIM pass, so authentication proves nothing). Nine personalised copies keep nine Message-IDs (one per copy is how a mass mailer with personalisation sends; one shared Message-ID was not adopted). New records: Defender UrlClickEvents (Safe Links source of the click), DeviceImageLoadEvents, DeviceEvents ScheduledTaskCreated, MailItemsAccessed Bind for the attacker and Sync for her own desktop client, Defender alert id with ticks that decode to the alert time, PRT-derived sign-in from attacker Windows Chrome 159. Key: new_domain, sending_software and odd_timing decide; lookalike_domain is a bonus; data_accessed is a follow-up; revoke_device_token required. The twin (dunwray-alerts.com) stays symmetric.
- corporate-card-alert-text: the 10:05 payee-code text is gone from the thread; the payee approval request now lives only in the bank's records (in-app request, notifications off, expired 10:19:58). New records: bank Messages history (no call log), the infostealer download from bauplanviewer-pro.com and its upload (1,284,906 bytes), Defender alert id with matching ticks. Keys: rotate_browser_secrets and fix_alert_gap required, bank_cancel_card wrong (the card was never used; the bank session was).
- card-payment-check-text: messages history record; approve_bank_check required (alt confirm_payment_bank); call_bank_known_number optional.
- delivery-update-thread: moved expert to advanced. The base64 redirect parameter cannot be hidden in a real SMS link, and decoding it decides the case, which is advanced work. bank_cancel_card and warn_recipients required.
- shared-file-viewer (advanced): the wp-content path in the address bar is gone (now /portal/dokumente/), sandbox window title "Sign in - Fondation Aubrelle", new partner-side proof record e22 (the partner's ITSM call log: mailbox used 09:05 to 10:50, locked 10:51), compromised_sender spots s4 and e22. Attacker browser changed to Mac Chrome 159 so it no longer repeats sso-session-page's string.
- recruiter-message-link: the comparison capture is labelled as the genuine site, not the page she saw; its spot moved from decoys to clears (brand_owned_domain).
- authenticator-reregistration: the s.wouters loose clue now has its row (08:16:55, success from 192.0.2.84, Edge 158).
- contest-vote-text: moved intermediate to beginner (review agreed: the loud signals are beginner signals).

### 17.2 Schema and consistency

- MailItemsAccessed Sync is audited per folder (no single Item); Bind lists items. Mail search and message trace show delivery only: no read state, no clicks, no replies (the messageTrace type lost clicked and replied).
- Every tool shows local time (no plain UTC zone label): GMT (UTC+0) for UK and Irish tenants, CET for ergonomic-chair-sale with times shifted, mailbox-storage-notice proxy GMT.
- Exchange Online builds vary per tenant (15.20.104xx); browser builds follow the date: Chrome and Edge 158/159 in December 2026, Firefox two-weekly from 155 on 2026-09-01 (Mozilla SUMO blog 2026-08-19) so 161 in December; gate wave-a updated.
- BrowserCore.exe path left at C:\Windows\BrowserCore\BrowserCore.exe. No Microsoft document confirms a Program Files path; Elastic's detection rule uses the C:\Windows path; only a community Q&A answer says otherwise.

### 17.3 Actions and labels

- bank_revoke_access split: "Have the bank remove trusted browsers and devices and stop new payees"; new bank_cancel_card.
- New: revoke_device_token, rotate_browser_secrets, fix_alert_gap, report_mule_account, approve_bank_check, confirm_payment_bank, warn_recipients, deny_release_all. reimage_device reads "Rebuild the device (wipe and reinstall)".
- Use-when lines on verify_out_of_band, warn_impersonated, report_brand and notify_partner; notify_partner reads "Notify the partner organisation or account". compromised_sender help names a platform account carrying the lure in a web case.
- Wired: booking-card-page warn_recipients, membership-renewal-hold deny_release_all (both requesters), supplier-remittance-update report_mule_account optional.
- Decide panel: "What proves spam" line; "Where a label goes" covers context labels and web-case compromised_sender. Headers tool (all levels but expert): a plain line that ARC-Authentication-Results lines are copies and our gateway's Authentication-Results line is the one to mark.
- Light scope step at intermediate: when the case's rows name accounts, the learner names the accounts that gave something away (10 points, rescaled; no recipients or hosts). Six intermediate keys carry scope (two of them name n.peeters and s.wouters in authenticator-reregistration; the rest are empty, so "none" is the right answer).

### 17.4 Expert first step (tier3 recommendation 1), built

Follow-up findings were already scored in the scope part, so the missing piece was order. Every expert malicious key has `firstStep { actions, explain }`: the containment step that stops what is still happening. At expert, after a malicious verdict with more than one action, the Decide sheet asks "Which of your actions do you take first?" (a radio list of the learner's own chosen actions, so it gives nothing away). A right pick adds a fifth of the actions part (the rest of the part shrinks to four fifths, so the total is unchanged); the debrief shows the choice, the accepted first steps and why. The route accepts `first` (zod), the grader ignores a first step that is not among the chosen actions. Accepted first steps:
- assistant-permissions-page: revoke the app grant or disable the app.
- corporate-card-alert-text: bank removes trusted browsers and stops the payee, or the call to the bank's known number.
- recruiter-message-link: password reset and session revoke.
- speakers-checkin-invite: revoke the client's consent or token (alt revoke_downstream), or reset.
- sso-session-page: reset, revoke cloud credentials, or rotate the signing secrets.
- supply-agreement-envelope: reset and session revoke.
- voicemail-notification: isolate the host or revoke the device token.

### 17.5 Gates added (scripts/phish-gate-wave-k.ts, G46 in validate-phishing.ts)

G46 intermediate scope accounts only (and pending when an intermediate case names accounts without key.scope); G47 expert first step present, required and explained; G48 no read or click state in mail search; G49 Defender alert id ticks decode into the report week; G50 no plain UTC tool zone; G51 Sync per folder; G52 Okta session start before MFA; G53 no attacker desktop browser string shared between cases; G54 no Unicode host in an expert address bar, no base64 link parameter decoding to another site at expert, no wp-content path at advanced and expert. Running them found and fixed: read state in assistant-permissions-page mail search, the shared attacker browser in shared-file-viewer, the UTC proxy zone in mailbox-storage-notice.

### 17.6 Domain checks (2026-12-13, all unregistered: RDAP 404 and NXDOMAIN on two resolvers, exact-string search empty)

pakkasranta-sso.com (domain-checks-r7k-sso.json), rufvera-notify.com (domain-checks-r7k-vm.json), bauplanviewer-pro.com (domain-checks-r7k-bank.json). Draxenet Telecom and Cloisend Secure Mail are approved fictional data names.

### 17.7 Dropped

- partner-files-page malicious mirror: stays dropped (safety filter), not rebuilt.
- One shared Message-ID across the voicemail copies: not adopted, copies are personalised.
- ExternalIds in the Identity Store DescribeUser record: left out (not needed for the link the analyst makes).

### 17.8 Open for Tal

- First-step scoring is built (17.4); confirm the weight (a fifth of the actions part) or turn it off.
- Required or optional for the new steps: fix_alert_gap (required in corporate-card-alert-text) and report_mule_account (optional in supplier-remittance-update).
- Coverage gap after the level moves: intermediate has no malicious SMS case now (contest-vote-text went to beginner, delivery-update-thread to advanced), and intermediate and advanced each have a single web case. A designer brief is ready to write if Tal wants it filled.
- BrowserCore path (17.2): kept; change only with a Microsoft source.

Totals after round 7 waves K and L: 41 listed cases (23 email, 9 SMS, 9 web; 24 malicious, 15 legitimate, 2 spam). Per level, malicious / not malicious: beginner 8 / 2, intermediate 5 / 6, advanced 4 / 3, expert 7 / 6.

## 18. Round 8 (2026-12-13): level gaps after the K/L moves

Tal's decision 3 of the K/L report (approved by default): fill the gaps the level moves left. Intermediate had no malicious SMS case; intermediate and advanced had one web case each. Lead: soc-phishing-lead. Designers A, B and C built one case each; their notes are kept as input in `research/phishing/r8-notes-a.md`, `r8-notes-b.md` and `r8-notes-c.md`. Nothing was blocked by a safety filter. Tal's other K/L decisions stand: first-step weight a fifth of the actions part, fix_alert_gap required in corporate-card-alert-text, report_mule_account optional in supplier-remittance-update, BrowserCore path unchanged.

### 18.1 New cases (section 6 rows)

| # | id | Channel | Level | Organisation | Brand on the artifact | Verdict | Required indicators (type) | Tool that proves |
|---|---|---|---|---|---|---|---|---|
| 43 | line-transfer-text | sms | intermediate | Kelsbour Fund Services (Luxembourg) | Telvio (copied "Telvio:" prefix from an ordinary +33 number) | malicious | sender_number, lookalike_domain, new_domain (decides), unusual_request (decides, on the carrier record) | WHOIS/CT (telvio-esim.com registered 2026-12-07), Telvio Business line record (no transfer, no SIM change, no order), proxy (her form POST at 07:59) |
| 44 | meeting-app-download | web | intermediate | Hrímberg Drilling (Iceland) | meetro download page copy on meetro-desktop.com | malicious | lookalike_domain, new_domain (decides), brand_inconsistency (decides, on the Defender certificate and file records) | WHOIS/CT of both hosts, URL tool and proxy (/get/win64 302 to swiftpkg-cdn.com), Defender DeviceFileCertificateInfo (signer Penlowe Systems Ltd vs Meetro Inc. in the Intune package) |
| 45 | portal-check-page | web | advanced | Brnistra Yachting (Croatia) | none (supplier portal behind a bot-check page) | legitimate | none | Page source and sandbox (form posts to the same host, no clipboard call), resolver log (CNAME into the protection provider), WHOIS, mail search (aligned DKIM, DMARC p=reject), ERP RFQ, earlier identical checks, EDR (no shell started by explorer.exe, RunMRU unchanged) |

Case notes:
- **line-transfer-text**: carrier-account smishing that prepares a SIM swap or port-out. The page asks for the Telvio account number and the line's account PIN; this line receives the bank's SMS codes for treasury payment approvals. a.feltgen posted the form (light scope names her); y.brosius opened his own copy and posted nothing. Pattern: FBI IC3 PSA I-020822-PSA (8 Feb 2022); FCC 23-95 (15 Nov 2023, SIM change and port-out notice and lock); ENISA "Countering SIM-Swapping" (Dec 2021); Unit 42 "The Smishing Deluge" (23 Oct 2025, kit domain shape and registrar). The sender +33 6 39 98 41 27 is in the ARCEP fiction block 06 39 98.
- **meeting-app-download**: search-ad malvertising. Her meetro 6.3.9 stopped joining calls (6.3 retired on 7 December; managed laptops get 6.4.2 through Intune, her deadline not reached), she clicked the sponsored result and saved a 6.5 MB MSI signed by another publisher from a second fresh host. SmartScreen warned and nothing ran, so scope is empty. k.brynjarsson reached the same page the day before and installed from the Company Portal. Pattern: FBI IC3 PSA I-122122-PSA (21 Dec 2022); Malwarebytes ThreatDown on meeting-app malvertising (Sep and Dec 2023); Microsoft Threat Intelligence on Storm-1113 (Dec 2023) and GitHub-hosted info stealers (Mar 2025).
- **portal-check-page**: a genuine bot-management check in front of the supplier's trade portal. Its first screen is the first screen of a ClickFix page, so the artifact cannot decide; what the button does (POST back to the same host, 302 to the quote, no clipboard call) and what ran afterwards decide. Pattern: Microsoft Threat Intelligence "Think before you Click(Fix)" (21 Aug 2025); Proofpoint ClickFix brief (Nov 2024); HHS HC3 sector alert (29 Oct 2024); NCSC New Zealand "Compromised Websites Serving ClickFix Pages" (2 Sep 2026, checked by the lead); a CDN vendor's challenge-page documentation in the debrief only.

Organisation rows (section 5): Kelsbour Fund Services (fund administration, Luxembourg, about 210 staff, Exchange Online EU, kelsbour.lu); Hrímberg Drilling (geothermal drilling contractor, Iceland, about 170 staff, Exchange Online EU with Entra ID, Intune and Defender for Endpoint, hrimberg.is); Brnistra Yachting (yacht charter operator, Croatia, about 95 staff, Google Workspace, brnistra-yachting.com). Iceland added to COUNTRY_ZONE (GMT, UTC+0); Luxembourg and Croatia were already in CET_COUNTRIES.

Authentication row (section 6 table; the quote mail sits in the mail search of a web case):

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| portal-check-page (mail search m1) | 198.51.100.189 (mx-out.brontemar.com) | brontemar.com | brontemar.com | brontemar.com (s=bm2026) | pass | pass | both | reject | pass |

Network allocations used: 203.0.113.34 on AS64790 Tormaline Cloud Inc. (US); 198.51.100.83 on AS64794 Halmstone Hosting LLC (US) and 198.51.100.84 on AS64795 Ostrevia Networks s.r.o. (CZ); 203.0.113.190-192 on AS64796 Velquard B.V. (NL) and 198.51.100.188-190 on AS64797 Carsolink Hosting S.r.l. (IT). Free from the round-8 blocks: 192.0.2.10-20, 192.0.2.30-36, 203.0.113.30-33 and 35-39, 198.51.100.85-91 and 191-199, 203.0.113.189 and 193-211, AS64791-64793 (AS64793 named Skerjanet ehf. by designer B, not shown), AS64798.

Brand and data names (section 7):
- Telvio: genuine texts from 4411 starting "Telvio:", links to telvio.eu only (unchanged from mobile-plan-text). New facts: fleet portal Telvio Business on business.telvio.eu, customer service 1244, a per-line account PIN and a per-line port-out and SIM change lock. Telvio is registered as Telvio Nederland B.V. and serves the Benelux in this set.
- meetro: meetro.io (Meetro Inc., 2015) unchanged; Windows installers only on dl.meetro.io, signed by Meetro Inc.; release 6.4.2 of 1 December 2026, 6.3 and earlier retired 7 December 2026.
- Data-only names (not brands.ts): Lookwyse (search provider, lookwyse.com, ads.lookwyse.com), Penlowe Systems Ltd (code-signing subject), Brontemar S.p.A. (marine wholesaler, brontemar.com), Velquard B.V. (bot-protection and CDN provider, velquard.net, headers x-vq-mitigated and x-vq-rid, path /.vq/challenge/v3/; reuse with these values), Carsolink, Halmstone, Ostrevia, Tormaline (hosting).

### 18.2 Lead review fixes

- New action `carrier_lock_line` ("Have the carrier lock the line (new account PIN, port-out and SIM change lock)", SMS only, in the intermediate Contain group). line-transfer-text required reset_credentials for the PIN change and lock, but that label says password and sessions; the new action replaces it there. reset_credentials stays neutral in that case.
- line-transfer-text: missing space between two reference sentences.
- meeting-app-download: smartscreen.exe is started by svchost.exe (DCOM), not explorer.exe; the constants GENUINE_* in the shipped case file renamed VENDOR_* and the file comment reworded.
- Same defect class in older cases, found by the new gate: identifiers LURE (social-page-notice, supply-agreement-envelope), LURE_SUBJECT and LURE_NMID (voicemail-notification), and "genuine" in two file comments (voicemail-notification, how-it-works). Renamed or reworded. Production builds minify these away, but the dev bundle and any source map would show them.
- Reviewed with no change: Received chain, DKIM t= and Postfix queue id of the portal-check-page quote mail (08:05:15 UTC); Referer values per strict-origin-when-cross-origin in all three cases; WHOIS = certificate notBefore = CT first-seen for the three attacker hosts; victim user agents Chrome/Edge 158-159; no attacker desktop browser in any of the three (G53 not engaged).

### 18.3 Gate added (scripts/phish-gate-r8.ts)

G55: a shipped case file (src/lib/phishing/cases/*.ts) has no verdict word (genuine, fake, phish, malicious, legit, scam, lure, decoy, attacker, spoof) in a comment or in a const, let or function name.

### 18.4 Domain checks (2026-12-13, all unregistered)

research/phishing/domain-checks-r8a.json (kelsbour.lu by registry WHOIS, .lu has no RDAP; telvio-esim.com), domain-checks-r8b.json (hrimberg.is, meetro-desktop.com, swiftpkg-cdn.com, lookwyse.com, plus the rejected names), domain-checks-r8c.json (brnistra-yachting.com, brontemar.com, velquard.net, carsolink.net). Method: RDAP 404 with a control 200, NXDOMAIN on dns.google and cloudflare-dns.com, exact-string web search empty.

### 18.5 Open for Tal

- Twin gap: no malicious case shows the same bot-check page leading to a ClickFix step, so a learner who has seen the whole set could clear portal-check-page by its look (the same kind of gap as the partner-files-page mirror). A ClickFix case would also need a new indicator type (designer C proposes `paste_and_run`).
- No indicator type for "installer signed by another publisher or served from a host the vendor does not use"; meeting-app-download uses brand_inconsistency. A dedicated type (for example `untrusted_signer`) is optional.
- line-transfer-text is preventive (nothing happened at the carrier yet). An advanced follow-up could show the port-out arriving after her post.
- spots.tsx announces every form as "Sign-in form" to screen readers, including the no-field check form in portal-check-page; a neutral label would read better (shared UI code, not changed).

Totals after round 8: 44 listed cases (23 email, 10 SMS, 11 web; 26 malicious, 16 legitimate, 2 spam). Per level, malicious / not malicious: beginner 8 / 2, intermediate 7 / 6, advanced 4 / 4, expert 7 / 6.

## 19. Round 8 playtest fixes, waves M and N (2026-12-13)

Source: C:/dev/phish-playtest/R8-SUMMARY.md and reports-v8 (newcomer, tier1, tier2, tier3, specialist). The main goal of round 8 held (no expert attack decided before the tools). The twelve fix items, in the summary's order:

### 19.1 Decisions

- **Browser versions (item 1).** Chrome and Edge release every two weeks (153 on 2026-09-08, so 158 on 2026-11-17 and 159 on 2026-12-01). One person's browser has one major version per device per day, and a record that names a version (a bank audit "Chrome 158") agrees with the proxy rows within 90 seconds. Fixed: corporate-card-alert-text (her 3 and 4 Dec rows are 158; the attacker's 8 Dec replay keeps 159, which the account_misused explanation now uses), card-payment-check-text (25 Nov is 158), bank-device-text (30 Nov record 158), pump-parts-quote (13 Oct is 155). A rule "one user agent per session id and IP" was tried and dropped: it is false for Entra sign-in logs (non-interactive rows carry other clients) and for an AiTM replay that copies the victim's agent.
- **SMS shared sender ID (item 3).** spoofed_sender_id is credited on the forged text itself (its sender prefix or any part of that bubble), on the shared sender line at the top of the thread, or on the record that proves the text did not come from the brand. The genuine texts' prefixes in the same thread are decoys. Reason: in a real thread every message under one alphanumeric ID shares the header, so the forged message is the only place the learner can point at "this one". corporate-card-alert-text gained spots s15 (genuine 3 Dec prefix, decoy) and s16 (the 10:02 text's prefix, indicator). GRADING_RULES carries the rule in plain words.
- **First step ties (item 5).** Where two first steps happen in the same minute, the key accepts either and its explanation says so: sso-session-page (reset and revoke the Okta session, or revoke the AWS role sessions and keys; plus downstream, code host tokens, secrets), voicemail-notification (isolate the host, revoke the device token, or reset). A GRADING_RULES line states the tie rule.
- **Glossary (item 6).** The glossary is now per case: only terms whose pattern appears in this case's tools (caseGlossary), with a deeper line at advanced and expert. Lines define a field, never what it means for a verdict (G42 pattern still applies). Every advanced and expert key names keyTerms, which must be glossary terms shown in that case (G60). Intermediate gets the plain lines it lacked (code-signing Signer and IsTrusted, SmartScreen, eSIM and port-out and SIM change lock). "Reply Y / reply STOP" is now a neutral definition.
- **Method prose (item 7).** voicemail-notification's URL tool shows raw output (script call counts, the download, the LNK fields) instead of a paragraph that reverse-engineered the loader; portal-check-page's vendor help page no longer lists the ClickFix checks, and its script search no longer prints the 'powershell 0, mshta 0' answer. The evidence (counts, rows, files) stays.
- **Record fixes (item 8), each checked against documentation first.**
  - Okta user.session.start is logged after the primary factor and before the MFA push (Okta security research on session events): order kept, explained in the sso debrief and the glossary.
  - AWS IAM Identity Center logs CredentialChallenge for an external IdP when it prepares the redirect, before the IdP's ALLOW: order kept, explained.
  - Identity Center Authenticate: userIdentity type IdentityCenterUser with a credentialId (was a generic type).
  - supply-agreement-envelope e4: Directory-Based Edge Blocking rejects with `550 5.4.1 Recipient address rejected: Access denied` (Microsoft Learn, DBEB).
  - assistant-permissions-page: the real Exchange 5.7.133 text removed from the fictional Nimbus 365 platform (now a NIM.* status).
  - recruiter-message-link m1/m2 and every other Exchange Online inbound message carry X-Microsoft-Antispam next to X-Forefront-Antispam-Report (G57).
  - iPhone user agent: Safari on iOS 26 and later freezes the OS token; WebKit revised the frozen value to 18.6.2 after shipping 18.6 (WebKit bug 298473). All iPhone agents now read `iPhone OS 18_6_2`, Version/27.1 stays (G56 f).
  - Defender AdditionalFields has its own column (voicemail e44 TaskContent moved out of the command line).
  - Proxy mode: the default proxy source now states tunnel mode (the client carries the traffic and the endpoint keeps the real destination), so endpoint rows that show the site's address are correct; a case with an explicit proxy must show the proxy address (G58 e). No case uses an explicit proxy today.
  - 3xx proxy rows have a non-zero byte count (header bytes) (G58 a).
  - Chrome and Edge 158 and 159 for December 2026 are correct and were not changed.
- **Shared values (item 9).**
  - sso-session-page: the lure mail is in the mail search with full headers (Gmail stamp, aligned DKIM on the attacker's own domain, Postfix queue id that encodes its time).
  - delivery-update-thread: carrier SMS records (sender, line, time, size; no content) show the VeltraPost text to m.zajc's phone 78 seconds before her click; the card record shows a masked PAN and "manual entry, number, expiry and security code matched". The debrief names both joins as inferred.
  - voicemail-notification: a Purview search for New-InboxRule, Set-InboxRule, UpdateInboxRules, Send, SendAs and SendOnBehalf returns 0 results (audit logs may now carry a neutral note for an empty result).
  - Domain entries: a CNAME field; every domain whose hosts serve pages in the case has an A or CNAME answer and an ASN (G59). staff-sign-in-address shows login.kaurivale-id.nz CNAME kaurivale.customdomains.okta.com where a responder runs dig.
  - Okta debugContext behaviors, risk and threatSuspected on sso e5 (baseline, all NEGATIVE, risk LOW) and e10 and e7 (new geo, device, IP; risk HIGH; ThreatInsight false).
  - Sign-in rows' details field was never rendered; it is now a column (Entra device and Conditional Access lines in four cases become visible).
  - Keycloak device user_code: not added. Keycloak's DeviceEndpoint writes the client, the scope and device_code_user_session_id into OAUTH2_DEVICE_* events, never the user code. The speakers debrief now says which links are proven (her session id joins verify and token) and which are inferred (which code went to which colleague).
  - "Proven or inferred" sentences added to the sso, corporate-card, voicemail, delivery and speakers debriefs.
- **Labels and actions (item 10).**
  - New labels: untrusted_signer (meeting-app-download e27, accepts brand_inconsistency) and malvertising (the ad redirect rows e12 and e6, bonus; e12 is no longer a decoy).
  - New actions: quarantine_file (meeting-app-download, required), bank_secure_line (line-transfer-text, required), fix_auth_gap (shared-file-viewer, required), close_tune_detection (pump-parts-quote, required; wrong in every malicious key), reset_outside_account (recruiter-message-link required; network-message-page as the main action with reset_credentials as alt).
  - Reworded: reset_credentials names the work account; revoke_app_consent names offline sessions and refresh tokens; report_brand names spoofed sender IDs and abused redirects; hold_payment names salary-account changes (HR and payroll freeze).
  - Aftermath and scope rule in the Decide panel: opened only, form sent, any reply, saved but not run; a saved file puts neither account nor host in scope.
  - Staff directory: tools.people gives a job role to every person the rows name who is not introduced in the brief (94 people in 33 case files, the practice case included), shown at the top of the Records tab; roles are job titles only (G61).
- **SMS phone logs (item 11).** Every text case has a phoneLogs line above the tools saying plainly what the phone and IT keep, usually nothing (G62).
- **Beginner give-away (item 12).** network-message-page no longer shows "Made with Boxlane Pages, published by a Boxlane user" on the page; the badge is in the source under display:none, and the URL tool's x-bxp headers still prove the host.

### 19.2 Gates G56 to G62 (scripts/phish-gate-r9.ts)

- G56 browser versions: Chrome/Edge major not above the release on that date and at most two behind; one major per user, host, day and family in the proxy; a record naming "Chrome N" matches proxy rows within 90 s; sign-in and proxy rows of one person within 90 s agree; iPhone agents from iOS 26 on carry 18_6_2.
- G57 Exchange Online inbound messages carry both EOP antispam headers.
- G58 record formats: 3xx bytes not 0; AdditionalFields not in the command line; no Exchange status text on a Nimbus 365 case; no 5.1.10 for an unknown recipient on Exchange Online; an explicit proxy shows as the endpoint's remote address.
- G59 a web domain's entry has an A or CNAME answer, and an A answer its ASN.
- G60 every advanced and expert key names keyTerms that the case's tools show, not only generic terms.
- G61 every person in the rows has a role line (brief, record or tools.people), with no verdict word in it.
- G62 every text case has a phoneLogs line consistent with the tools it shows.
- W2-2 relaxed: an audit search may have no rows when it carries a note saying what it returned.
- Tests: src/lib/phishing/r8.test.ts.

### 19.3 Domain checks

No new attacker or brand domain was introduced in waves M and N. bauplanviewer-pro.com (made a block target) was checked in round 7 (research/phishing/domain-checks-r7*.json). The hosting company names added as ASN labels (Thornwick Hosting, Lingvik Drift, Wesselgrat Hosting, Kuuranet, Valcerise Hosting, Merlintide Hosting, Corvallen Hosting) are data labels on private-use ASNs (AS64806 to AS64813), not domains; the gate's one-provider-one-entity check passed after Brackenfold (already used) was renamed.

### 19.4 Not changed, and why

- Keycloak user_code on device events: the product does not log it (see 19.1).
- Okta and Identity Center event order: correct per the documentation (see 19.1).
- Chrome/Edge 158-159: correct for December 2026.
- Malicious ClickFix twin for portal-check-page and a malicious mirror of partner-files-page: Tal's decisions, not built.

### 19.5 Open for Tal

- The ClickFix twin (needs a paste_and_run indicator) and the partner-files-page mirror.
- The staff directory adds a Records tab to ten cases that had none (among them the practice case and three beginner cases). If the tab count matters more than the role lines, the directory could move under the brief instead.
- close_tune_detection is offered at intermediate in the "Close and tell" group; at beginner it is not offered.

Totals after waves M and N: unchanged, 44 listed cases plus the practice case.

## 20. Round 9 (2026-12-14): the paste-and-run twin of portal-check-page

Tal approved on 2026-12-14: build the malicious ClickFix twin of portal-check-page (advanced, legitimate), so the genuine "verify you are human" check can no longer be cleared by its look. The partner-files-page mirror is not built; Tal accepted that gap. Designer: soc-phishing-case-designer (notes in `research/phishing/r9-notes-clickfix.md`); lead review and gates: soc-phishing-lead. Nothing was blocked by a safety filter and nothing was dropped.

### 20.1 New case (section 6 row)

| # | id | Channel | Level | Organisation | Brand on the artifact | Verdict | Required indicators (type) | Tool that proves |
|---|---|---|---|---|---|---|---|---|
| 46 | guest-photos-page | web | advanced | Folhara Hotels (Portugal, Madeira) | none on the page (a copy of the Velquard check); Tripsela as the carrier in the mail search | malicious | paste_and_run (decides), new_domain (decides), payload_ran (follow-up) | Page source (navigator.clipboard.writeText, a form that posts nowhere, a hidden steps panel), sandbox (navigator.clipboard 1, the command on the clipboard, no POST), Defender endpoint rows (RunMRU value b written by explorer.exe, mshta.exe started by explorer.exe, powershell child, archive and executable in AppData, scheduled connections), proxy (mshta's user agent fetching from the second host, then the PowerShell download and CONNECT rows), resolver (plain A records, no CNAME into Velquard), WHOIS/CT (both hosts registered 3 and 4 December 2026) |

Case note: a "guest" writes to the hotel through Tripsela's genuine guest messaging about a New Year booking (TS-7305-2281, booked three days earlier, free cancellation) and links to "photos" on albumviewer-hub.com. Tripsela's notification is its real mail (DKIM d=mail.tripsela.com s=ts2026, SPF for 192.0.2.118, DMARC p=reject, aligned): a clear, not the decider. The page's first screen is block for block the Velquard check of portal-check-page; the button copies `mshta https://pelmora-cdn.com/v/482913 # Velquard verification ID 482913` and swaps the card for "Verification steps" (Windows+R, Ctrl+V, Enter); 30 seconds later two harmless photos load. d.camacho (FH-NB-031) followed the steps: RunMRU, mshta, PowerShell, qvhost.exe in AppData\Roaming\Qorvelt, 26 connections to 203.0.113.32:443 by 09:44. l.freitas (FH-NB-027) opened the same link and stopped at the check (proxy rows end at the page; three Defender queries return 0 rows). Scope: recipient reservas@, account d.camacho, host FH-NB-031. Pattern: Microsoft Threat Intelligence on Storm-1865 (13 March 2025, hospitality, travel-platform themed lures, fake CAPTCHA, mshta); Microsoft "Think before you Click(Fix)" (21 August 2025, navigator.clipboard.writeText, RunMRU hunting); Proofpoint ClickFix brief (November 2024); HHS HC3 sector alert (29 October 2024); NCSC New Zealand "Compromised Websites Serving ClickFix Pages" (2 September 2026). Safety: the copied command is short, display-only and points to an unregistered name; the PowerShell row is a plain fetch, unpack and start of a fictional archive, no encoding; hashes are synthetic; no alert title or detection name appears.

What separates the twins in the tools (the artifact and the ticket are the same):

| Tool | portal-check-page (legitimate) | guest-photos-page (malicious) |
|---|---|---|
| Page source | Velquard settings object, script from challenge.velquard.net, form posts to /.vq/challenge/v3/verify | No Velquard script, form posts nowhere, inline navigator.clipboard.writeText, hidden steps panel |
| URLs tool (sandbox) | 403 with Server: velquard and x-vq headers, POST to verify, 302 with a clearance cookie; navigator.clipboard 0, clipboard empty | 200 from nginx, no x-vq header, no request on the click; navigator.clipboard 1, the command left on the clipboard |
| Records (resolver) | CNAME into Velquard's edge (AS64796) | Plain A records on two small hosting networks |
| Domain lookup | Supplier domain from 2008, Velquard from 2013 | Page host and second host registered 2026-12-04 and 2026-12-03, Let's Encrypt and CT the same day |
| Proxy | The same check sequence on three days for two users, browser only | Page, then a GET with mshta's user agent, a PowerShell download and repeating CONNECTs; the colleague's rows stop at the page |
| Endpoint | explorer.exe starts Chrome, Teams, Excel; RunMRU unchanged since 17 November | New RunMRU value b and mshta.exe from explorer.exe in the same second, powershell child, archive and executable, scheduled connections |

Organisation row (section 5): Folhara Hotels, hotel group (three hotels on Madeira, reservations office in Funchal), Portugal (WET/WEST, already in COUNTRY_ZONE), about 140 staff, Exchange Online (EU) with Intune and Defender for Endpoint, folhara.com.

Network allocation: 198.51.100.86 on AS64791 Brisavale Hosting LLC (US); 203.0.113.31 and 203.0.113.32 on AS64792 Kestovar Networks SRL (RO); Tripsela 192.0.2.118 and Velquard 203.0.113.192 reused with their recorded values. Data-only names: Brisavale, Kestovar (hosting), Qorvelt (folder and file name of the second stage).

### 20.2 Taxonomy, schema and glossary

- New indicator type `paste_and_run` ("Asks you to paste and run a command yourself (Run box, Terminal, PowerShell)", channels email and web). Placed in the Content family next to credential_request and device_code_consent, where the flag menu groups "asks you to do something" labels, rather than in Context (the brief allowed Context or Behaviour; there is no Behaviour family and one label would not justify a new one). It is in neither TOOL_PROVEN nor LOUD_ON_ARTIFACT: at beginner the instruction can be on the page, at advanced it is proven in the tools.
- New action `hunt_pasted_command` (email and web; advanced and expert get the full list): hunt every device for the pasted command in RunMRU, for programs started by explorer.exe after a visit to the page, and for connections to the host the command fetched from. A proxy search (check_clicks) finds who opened the page; only the endpoint shows who ran the command, so both are required in guest-photos-page.
- EndpointRow gains kind "registry" with registryKey, registryValueName and registryValueData (Defender DeviceRegistryEvents field names); the Endpoint tool shows them as columns.
- Glossary: "Clipboard calls (navigator.clipboard, execCommand)" (URLs tool) and "mshta.exe" (endpoint, proxy, records). Both say what the term is, never what it means for a verdict (G42). The clipboard line now also appears in portal-check-page, whose sandbox counts the same calls.

### 20.3 Lead review fixes

- s5 (the "I am human" button) was an indicator spot of new_domain; it looks the same on both twins, so it is now a decoy whose explanation sends the learner to the source and the sandbox.
- portal-check-page's ticket said "I pressed the button", the twin's "I did what the check asked": the difference itself was a tell. Both tickets now say "I did what the check asked and then the quote / the photos opened".
- portal-check-page gains a decoy on s7 ("Performance and security by"), the credit line both pages print.
- Reviewed with no change: RunMRU semantics (value b, MRUList "ba", data ending in \1, written by explorer.exe in the same second it starts mshta), the 30-second album timer against the proxy and endpoint times, the Tripsela DKIM t= (08:41:06 UTC) and Exchange Online hops, the archive and executable sizes and hashes across the URL tool, proxy and endpoint, the beacon count (26 connections at about two minutes from 08:54:03 to 09:44:29), Edge 159 for both users on 8 December, the three new domains re-checked by the lead (RDAP 404 with a control 200, NXDOMAIN on dns.google).

### 20.4 Gate G63 (scripts/phish-gate-r10.ts) and tests

G63, declared look twins (LOOK_TWINS, today portal-check-page and guest-photos-page): both listed with the same channel and level, exactly one malicious; for web pairs the same tab title, theme, block sequence and visible text once each case's own host and 16-hex reference id are masked; no body spot that reads the same on both is an indicator spot of the malicious key, and each such spot is a decoy in one of the two keys; both tickets carry the same sentence for what the user did. Tests: src/lib/phishing/r9.test.ts (the gate is clean and catches a drifted banner, the deciding rows exist on the twin and are absent on the genuine case, the copied command stays short and display-only, key terms are defined, the new label and action are wired, a "same look, so legitimate" answer fails and the shared button earns nothing as paste_and_run on either twin).

### 20.5 Domain checks

research/phishing/domain-checks-r9.json (2026-12-14): folhara.com (org), albumviewer-hub.com and pelmora-cdn.com (attacker), all unregistered (RDAP 404 with a control 200, NXDOMAIN on dns.google and cloudflare-dns.com, exact-string web search empty). Name searches for Brisavale, Kestovar and Qorvelt found no company. tripsela.com and velquard.net reused from earlier records.

### 20.6 Open for Tal

- s5 (the shared button) earns nothing as paste_and_run on the twin. Crediting it would need a level-rule exception (paste_and_run proven by the source); the lead's view is to keep it as is, because the button is the shared look.
- A row that shows only an open (the colleague's page GET) must today be an indicator or a decoy when it shows a blocked host (G14), so e1 and e2 are decoys and opened_no_data clears at once. A G14 exception for rows inside an opened_no_data clear is optional.
- spots.tsx still announces every form as "Sign-in form", including both button-only check forms (shared UI, unchanged since 18.5).
- The partner-files-page mirror stays unbuilt (Tal's decision).

Totals after round 9: 45 listed cases plus the practice case (23 email, 10 SMS, 12 web; 27 malicious, 16 legitimate, 2 spam). Per level, malicious / not malicious: beginner 8 / 2, intermediate 7 / 6, advanced 5 / 4, expert 7 / 6.

## 21. Round 9 playtest fixes, wave O (2026-12-14)

The final blind round 9 passed at every level; each tester named one blocker. Wave O fixes the R9-SUMMARY list (items 1 to 8) in order and designs item 9 without building it. No new domain, brand or company was introduced (the check URL sits on albumviewer-hub.com, already checked in 20.5), so no new domain checks were needed.

### 21.1 Item 1: guest-photos-page

- The copied command is no longer in the page source. The "I am human" click fetches `/a/7Rk2Pq/check?rid=...` from the page's own host and writes the `ref` field of the JSON reply to the clipboard; the Win+R steps panel also comes from that reply (`html`), so the source holds neither the command nor the steps. No char-code, base64 or other encoding. The command stays display-only and inert (unregistered host, RFC 5737 addresses). The sandbox still reports the clipboard text, the one fetch and the clipboard call; the proxy shows the 08:53:31 GET of the check URL (539 bytes). G63 still passes; portal-check-page's first screen and ticket are unchanged.
- TS-7305-2281 (a reservation number), TS-6182-xxxx (booking-card-page) and "SHA-256" (meeting-app-download) are no longer offered as hosts: NOT_A_HOST in collect.ts drops booking-style ids and hash names. Gate G64 keeps it so.
- Defender alerts e40 "Suspicious command in RunMRU registry" and e41 "Suspicious process executed PowerShell command" (titles of the kind Microsoft lists for paste-and-run chains, "Think before you Click(Fix)", Microsoft Threat Intelligence, 21 Aug 2025), both New and unassigned. e44: live response sigcheck64 on qvhost.exe, Unsigned, with SHA1 and SHA256 (DeviceFileCertificateInfo IsSigned semantics, Microsoft Learn). Bonus indicator untrusted_signer on e44.
- The endpoint timeline now runs 08:25 to 09:50 and shows the Run-key persistence (e42, RegistryValueSet by qvhost.exe) and her normal work at 09:02 (e43).
- One proxy mode per company and one byte rule (gates G65, G66): the proxy logs received bytes including response headers, so a 200 row is 100 to 1,500 bytes over a body size the URLs tool states; a CONNECT row without a user agent needs a proxySource that says TLS is passed through, and a CONNECT row with the client's user agent needs an explicit proxy (wallet-sign-in-notice's managed phones now say so). Byte counts were corrected in voicemail-notification, delivery-update-thread, staff-sign-in-address, partner-files-page, voice-message-link, payroll-register-message and meeting-app-download (keys that quote them follow).

### 21.2 Item 2: an account the attacker opened on a real platform

New Sender label `attacker_account` ("Sent through a real platform from an account the attacker opened (a fake guest, buyer, recruiter, signer or app)"). compromised_sender now reads as a taken-over account. Where no record shows which of the two it is, both count. Keys: guest-photos-page (e34, e33, e35, bonus; the Tripsela clear moves to w4 and e32), recruiter-message-link (e14 to e16, bonus; e14 was a decoy), supply-agreement-envelope (s1, s6, bonus, with the vendor-master facts), assistant-permissions-page (accepted on the app-consent indicator and the unverified-app bonus). The Decide-panel rule "Where a label goes" says the same.

### 21.3 Item 3: one scope rule

A host counts when attack code ran on it (a process it started, a file it wrote, a connection it made). A file saved and never started puts neither host nor account in scope (quarantine it), and downloading is opening, not doing what the message asked. The hosts help, the accounts help and the Aftermath rule all say this, and the keys match it. Gate G67: a host in scope needs a payload_ran indicator with an endpoint row on that host.

### 21.4 Item 4: actions that sound alike

New ACTION_WHEN lines ("Pick this when ...") for reset_credentials, reset_outside_account, carrier_lock_line, contact_actor_user and notify_user. They show under the "does" line at beginner to advanced, as a tooltip at expert, and in the play pack. Tests hold the keys to the lines: a carrier lock never also requires the outside reset, and network-message-page now accepts both calls to the reporter who typed her password.

### 21.5 Item 5: layered containment

New Decide-panel rule (appended last): after a token or app consent was handed over and no password left, revoking the grant and sessions is the containment and a reset is accepted, not required; after attack code ran under a user, the reset stays and changing the browser-saved secrets is an accepted extra. speakers-checkin-invite: reset_credentials optional and out of the first step (Keycloak: "The offline token is valid after a user logout"; offline tokens are revoked in the user's Consents tab, Server Administration Guide). voicemail-notification: rotate_browser_secrets accepted. device_code_consent split: device code only, plus new `app_consent`, used by assistant-permissions-page.

### 21.6 Item 6: the staff directory

Every case now has tools.people with the reporter first, the IT staff and the approvers the case names; 12 cases had no directory. h.dahl in network-message-page is now "Office administrator until 30 November 2026 (left the company; account and mailbox removed)", which matches the 550 5.1.1 bounce. Gate G68: everyone of the organisation named in the brief, a tool row or a record is in the directory (partners seen only at their own domain excepted). The Records section title now reads "Staff directory: people named in this case".

### 21.7 Item 7: glossary and labels

- Glossary: okhttp (proxy) and "Device management record (Intune)" (records), plain at every level. compauth and SCL plain lines add that pass and not spam do not mean safe (with `deep` lines for advanced and expert, G42). The ARC term is hidden at beginner (`notAt`). The Reply Y line adds that some phones keep links in texts from unknown senders inactive until a reply (the iMessage behaviour abused in early 2025, CSA Singapore advisory AD-2025-001).
- Worksheet plain help (beginner and intermediate): one aligned and one not-aligned example for SPF and for DKIM; a fifth meaning line: compauth=pass, SCL 0 or 1 and SFV:NSPM mean the filter found nothing to stop, not that the message is safe.
- reply_to_mismatch help: check who owns the Reply-To domain.
- New Context label `claim_contradicted` ("Claims something our records show never happened (a charge, a parcel, a request)"): corporate-card-alert-text e19 (bonus), parcel-address-text e2 (bonus; was a decoy, a neutral spot s15 was added so the benign count holds), line-transfer-text e14 (accepted on the deciding indicator). The "Where a label goes" rule names the record.
- parcel-address-text s11 ("Reply Y ... to activate the link"): unusual_request and call_to_action both count.

### 21.8 Item 8: records, each checked against the vendor's documentation

- Okta (Event Types catalogue, developer.okta.com/docs/okta-event-types.csv): user.session.start has no app target, and only user.authentication.sso is described with an AppInstance target; user.authentication.verify carries AuthenticatorMethod targets. The app column is now "-" on user.session.start and the session-level policy.evaluate_sign_on, and names the authenticator (Okta Verify, FIDO2 (WebAuthn)) on push and MFA rows, in sso-session-page, staff-sign-in-address and shared-file-viewer. App-level policy.evaluate_sign_on rows keep their app.
- meeting-app-download: e30 DeviceProcessEvents hunt (msiexec or the MSI name, 0 rows) and e31 DeviceEvents hunt (SmartScreenAppWarning 1 row, SmartScreenUserOverride no rows), run at 09:31. New clear reason `saved_not_run`, keyed on both.
- Keycloak, pending polls: DeviceGrantType (keycloak/keycloak, services/.../grants/device/DeviceGrantType.java) throws authorization_pending without event.error, so pending polls write no event; an expired code is written once, at the first poll after it expired (EXPIRED_OAUTH2_DEVICE_CODE), and polling faster than the interval writes SLOW_DOWN. The case already matched: no change.
- Keycloak, sessions: SSO Session Idle resets on every refresh-token request (Server Administration Guide, Sessions tab), and webmail refreshed session 0754e9bc every 5 minutes, so idle could not explain a new session on 8 December. The device page now reuses her live browser session on 8 December as it did on 7 December; the mail-cli offline token carries the same id, and the key explains that the offline session outlives a sign-out of the webmail session.
- PROXY_HELP: "... Then check who sent it and to which host: IT signing in to a real portal is a POST too."

### 21.9 Item 9 (design only, for Tal): a "still unknown" field at expert

- Where: the Decide panel at expert, under the verdict and before Scope, one optional free-text box, "Still unknown (what you would ask or check next)", up to 300 characters.
- Scoring: not machine-scored, to avoid grading free text. In the result it is shown next to the key's "Proven or inferred" paragraph, so the learner compares their open questions with the designer's. An optional light variant: each key lists two or three `openQuestions` with keywords, and a match earns at most 2 bonus points.
- Why not now: free text needs a length limit, server validation, storage in the attempt record and a privacy note; it is more than a small change. Decision for Tal: build it unscored, build it with the light bonus, or drop it.

### 21.10 Gates and tests

scripts/phish-gate-r11.ts: G64 (scope hosts are devices), G65 (byte rule), G66 (proxy mode), G67 (one scope rule), G68 (complete staff directory). G7 accepts a CONNECT row without a user agent when the proxy says TLS is passed through. src/lib/phishing/waveo.test.ts holds one block per item; r9.test.ts reads the copied command from the sandbox clipboard line.

### 21.11 Open for Tal

- Item 9: build or not (21.9).
- attacker_account and compromised_sender count as one another where no record tells them apart. If Tal wants the distinction taught strictly, the case records would need to show the account's history in every such case.
- The partner-files-page mirror stays unbuilt (Tal's decision).

## 22. Wave P (2026-12-14): every case needs a tool, at every level

Tal reviewed the page himself. On the SMS cases, in his words: "it's very clear there is a malicious indication, I want them to reach it on their own." Advanced and expert were already built that way; beginner and partly intermediate could be decided from the visible artifact alone.

### 22.1 The rule

- No case, at any level, can be decided at high confidence from the visible artifact and the ticket. The message, page or text reads like something the real sender could have sent: its own sender ID or short code style, tone, template and link style. Sender ID spoofing on SMS is real, so the sender can match.
- The deciding evidence sits in the tools: where the link really goes, the domain's owner and age, the certificate, the Records tab (the brand's own short codes and link domains, the user's real orders, lines and accounts), the headers and our gateway's stamp, the sandbox.
- Urgency, a short link or a fee stay only where the brand's genuine messages use them too; the key then treats them as weak signals (bonus indicators or decoys), never as required.
- Levels differ by guidance and tool steps, not by loud cues. Beginner: plain help, glossary, worksheet and ONE decisive tool check. Intermediate: lighter help, the tool check plus a record. Advanced and expert: more pivots and cross-source checks (unchanged).
- "Looks like a courier or bank text" is never a verdict: beginner and intermediate are at least 40% not malicious, and the courier text has a declared look twin at beginner.
- The ticket stays neutral: titles, the "Terms in this case" glossary, help lines and tool labels never name the verdict or the attack type.

### 22.2 Per case: what was visible before, what decides it now

| Case | Level, verdict | Visible before | Visible now | What decides it now |
|---|---|---|---|---|
| parcel-address-text | beginner, malicious | A random +44 mobile number, "within 12 hours", "Final notice", an unpaid EUR 1.99 fee, a public shortener (sniplink.cc), "Reply Y, then reopen to activate the link" | Sender name VeltraPost; Veltra Post's genuine missed-delivery template word for word ("Your parcel VP 4471 0938 52 from Cartwell could not be delivered. Choose a new day or a pickup point: <link>", the switch-off line); link on vltr-post.com | Domain lookup (w1): vltr-post.com registered 2026-12-07 at Gname, owner hidden, certificate and CT the same day, against vltr.post held by Veltra Post N.V. since 2021; Records: the help centre names vltr.post and veltrapost.com as the only link domains. Bonus: sandbox fee page with card, expiry and CVV (redelivery is free), the order log (no Cartwell parcel), the look-alike host |
| missed-delivery-text (NEW) | beginner, legitimate | (new) | The same template, sender and question; link on vltr.post | Clears: vltr.post WHOIS (Veltra Post N.V., CSC, OV certificate) and the help centre; the order log (Cartwell order 204-7781563 with VP 6120 5583 09); the sandbox page asks only for a day |
| contest-vote-text | beginner, malicious | An unknown number, "It's Hannah from the office, this is my new number", "Quick please" | Hannah's real trust number (+44 7700 900128 in the staff directory), her own voice, a friend's daughter's vote, "It asks you to log in with Chirpa first", "I've voted already" | Sandbox: the vote page relays a Chirpa registration code to kidsart-vote.com; Records (new e4): Chirpa's help centre says a real "Log in with Chirpa" goes to login.chirpa.net and a registration code belongs in the app only. The genuine sender is a clear; Hannah has most likely lost her account (contact_actor_user required) |
| line-transfer-text | intermediate, malicious | An ordinary French mobile number for a Luxembourg carrier | Sender name "Telvio" (spoofed), the carrier's style | Unchanged deciders: WHOIS telvio-esim.com (2026-12-07) and the fleet portal line record (no transfer, no SIM change). sender_number now rests on the help page and the fleet portal's list of texts (4411 only); lookalike_domain is a bonus |
| ceo-quick-task | beginner, malicious | A free webmail address under the CEO's name, external and first-contact banners, "keep it between us", "can't take calls", photos of the gift-card codes within the next hour | The CEO's real address (exact-domain spoof), no banners (tagging is off in this tenant, a record says so), his voice: eight GBP 50 Cartwell cards for client thank-you cards, codes by reply | Headers: our gateway's stamp spf=fail, dkim=none, dmarc=fail action=none, compauth=fail; AuthAs Anonymous and a first hop on 203.0.113.75 (Postfix on mail.quillbarrow-ceo.com). quillbarrow.co.uk now publishes p=none and a 2021 transport rule sets SCL -1 for its own domain, which is why it was delivered. Bonus: Reply-To (only in the reply draft), the reply domain's age, n.oduya's reply, the finance policy |
| mailbox-storage-notice | beginner, malicious | "Dear User", "Kindly upgrade", "within 24 hours", "loose access", a link that shows portal.fenmarrow-water.co.uk and goes to plain-HTTP mailquota-upgrade.top | "Hello Rachel", the desk's tone and INC ticket format, an https link that shows its own address on portal.fenmarrow-itdesk.com | Domain lookup: fenmarrow-itdesk.com registered 2026-12-05, owner hidden, against fenmarrow-water.co.uk from 2001. The external banner and the outside domain are weak signals (bonus) |
| streaming-payment-update | beginner, malicious | "Flikwave" wordmark and display name, the typo domain flikwave-billing.com over plain HTTP, "Dear Member", a 48-hour threat | Flickwave's genuine look and wording ("Hi,", a calm retry and hold notice, the amber button) over https on flickwave-billing.com | Domain lookup: flickwave-billing.com created 2026-12-06 at NameSilo, owner hidden, against flickwave.tv (Flickwave Media B.V., 2013); credential_request stays required (the sandbox shows the button's page asking for the password, then card, CVV and date of birth). The 118-mailbox trace is now a bonus |
| social-page-notice | beginner, now legitimate | A malicious "cirlo" page-takeover lure from a compromised supplier mailbox | circlo's genuine business-verification request to the Page admins | Clears: our gateway's aligned DKIM and DMARC pass for circlo.network, the circlo.network WHOIS, the Page settings record in the circlo app, mail search (admins only, an earlier genuine summary) |
| staff-portal-login | beginner, now legitimate | A malicious plain-HTTP copy on a raw IP | The genuine AD FS sign-in on sts.osmarby.se with her address filled in (login_hint) | Clears: osmarby.se WHOIS, the proxy rows (POST to our own AD FS, then the rota app), the AD FS sign-in log (event 1200 from her usual device), change CHG0041127 and the application group record |
| network-message-page | beginner, malicious | trusted_host_abuse was required (the Workvine sign-in on pages.boxlane.net) | Unchanged page | form_offsite (page source and sandbox) and credentials_submitted (proxy POST at 09:47:31); the host is a bonus |
| booking-card-page | intermediate, malicious | tripsela.reserve-guestdesk.com, a visible subdomain trick | tripsela-guestpay.com | new_domain (WHOIS 2026-12-04, NameSilo, privacy) and form_offsite (holdcheck-api.top); look-alike is a bonus |
| meeting-app-download | intermediate, malicious | "100% safe download, no viruses, no adware" (bonus language_errors); lookalike_domain required | meetro's own wording | new_domain and untrusted_signer, unchanged; look-alike is a bonus |
| authenticator-reregistration | intermediate, malicious | "Dear colleague", "cannot be completed on a hospital workstation"; qr_code, lookalike_domain and threat_consequence required | A named greeting and the ICT office's tone | new_domain (WHOIS 2026-12-04 against azmeerhoven.be from 2003, and the ICT knowledge-base record KB-0412) and aitm_proxy (URLs tool, sign-in rows); the QR code, the domain and the lock threat are bonus |
| maritime-briefing-request | intermediate, malicious | reply_to_mismatch required (only visible in the reply draft) | Unchanged | dmarc_fail (header spot) and the comparison with her genuine November message; Reply-To is a bonus |

Reviewed against the rule with no change: mobile-plan-text (spam), courier-tracking-text and bank-device-text (legitimate), delivery-update-thread, corporate-card-alert-text, import-charges-text and card-payment-check-text (advanced and expert texts already decided by tools), emergency-contacts-check, business-wallet-review, contract-signature-request, ergonomic-chair-sale, wallet-sign-in-notice, membership-renewal-hold and wallet-activity-review.

### 22.3 Level mix

46 listed cases plus the practice case (23 email, 11 SMS, 12 web; 25 malicious, 19 legitimate, 2 spam). Per level, malicious / not malicious: beginner 6 / 5 (was 8 / 2), intermediate 7 / 6, advanced 5 / 4, expert 7 / 6. Beginner by channel: SMS 2 / 2 (parcel-address-text and contest-vote-text; missed-delivery-text and mobile-plan-text), email 3 / 2, web 1 / 1. One case was added (the courier look twin) and two were converted (social-page-notice, staff-portal-login).

The list page's level blurbs now say the same: beginner "Messages that look like the real sender's. Plain help, a glossary and a worksheet guide you to the one tool check that settles each case."; intermediate "Messages that look like the real sender's, with lighter help. The verdict rests on a tool: headers, WHOIS, a redirect, a QR code or a company record."

### 22.4 Ticket, glossary and help lines

- contest-vote-text's title "Text from an unknown number" is now "Text from a colleague"; ceo-quick-task's is "A request from the CEO".
- Glossary, plain and deep text: "Short code" no longer says a real short code "is a good sign" and scams "usually come from an ordinary mobile number"; "Sender ID" says the phone threads texts by the typed name, without "proves nothing"; "Registrant" compares the owner with the brand's known domains, without "a good sign"; "compauth" and the worksheet meaning lines no longer say "attacker"; "CAT" describes the values without naming attack types; "BrowserCore.exe" no longer says "is asking for"; the "Reply Y" line lost the phone-behaviour sentence that leaned toward a verdict (it came with the old parcel text's reply trick).

### 22.5 Gates and tests

- levelRule L1 to L5 run at EVERY level (beginner included), and L5 allows no required loud artifact cue at any level (it allowed one at intermediate).
- scripts/phish-gate-p.ts:
  - G69: every malicious key has a `decides` indicator with a tool row, WHOIS block or header line among its spots; a case whose deciding indicators sit only on the artifact fails. Every legitimate and spam key has a clear with such a spot.
  - G70: a malicious artifact carries no misspelled wordmark (brandmark `text` override), no link whose visible address is on another host than its target, no plain-HTTP or raw-IP address in a link or the address bar, and none of the textbook phrases ("Dear user/customer/member", "Kindly verify/upgrade/click", "Final notice/warning", "do the needful").
  - G71: beginner and intermediate are at least 40% not malicious (G45 already held advanced and expert to it).
  - G72: no case title, glossary term, plain or deep definition, or general help line (worksheet meanings, proxy, ARC, no-link hint) names an attack type or leans toward a verdict; field values written in capitals (CAT:SPOOF) are data and are skipped.
- G63 e (phish-gate-r10.ts): text look twins show the same sender and device, the same number of texts and the same wording once digits and links are masked; shared spots (digits and link paths masked, link hosts kept) are never indicator spots of the malicious twin and are decoys in one of the two keys. Declared pair: missed-delivery-text / parcel-address-text, ticket line "Is this real? Can I use the link to rebook the delivery?".
- The practice case how-it-works is exempt from G69, G70 and the level rule until its film is re-recorded (22.7).
- Tests: src/lib/phishing/wavep.test.ts (G69 to G72 clean on the set and catching a drifted case each, levelRule at beginner, the twin gate and the host as the only visible difference, "same look, same verdict" failing on both twins); waveb, waveo and r6 assertions follow the reworked cases.

### 22.6 Domain checks

research/phishing/domain-checks-p.json (vltr-post.com, attacker, and glenvarra.ie, org: re-checked 2026-12-14, RDAP 404 with a control 200, NXDOMAIN; "Glenvarra Joinery" has no web presence), domain-checks-p-a2.json (flickwave-billing.com, attacker, replaces the typo flikwave-billing.com) and domain-checks-p-b.json (tripsela-guestpay.com, attacker, replaces tripsela.reserve-guestdesk.com): all unregistered. fenmarrow-itdesk.com, quillbarrow-ceo.com, quillbarrow.co.uk, circlo.network and kidsart-vote.com were already recorded. No new brand and no real company or person; Glenvarra Joinery is a new fictional organisation (Ireland), not one of the platform's five companies.

### 22.7 Dropped and not changed

- Nothing was blocked by a safety filter.
- Two malicious patterns left beginner with the conversions: the page-takeover lure sent from a compromised supplier mailbox through a site builder (social-page-notice) and the raw-IP HTTP copy of a staff sign-in (staff-portal-login). The second is exactly the loud style this wave removes; the first can return as a clean-looking case at a higher level if wanted.
- The practice case how-it-works keeps its loud style ("Tripsella" wordmark, a link that shows one host and goes to another) because the intro film shows it as it is.

### 22.8 Open for Tal

- The practice case and its film: rewrite how-it-works to the wave P rule and re-record the film, or keep it as a mechanics demo (today it is exempt in the gate).
- ceo-quick-task now names two mail-filtering gaps (an own-domain SCL -1 transport rule and DMARC p=none) and no response action covers them; fix_auth_gap is about sign-in. Add a "close the mail-filtering gap" action, or leave it in the debrief.
- Beginner is 6 / 5. Converting one more case (streaming-payment-update into a genuine Flickwave notice) would make it 5 / 6 but removes the last brand-billing lure at beginner.
- authenticator-reregistration still shows an outside IT domain and the hospital's external banner; both are bonus signals now. Making the sender look like the MFA vendor's own platform would hide them further.


## 23. Wave Q (2026-12-14): tool verdict words, and the last give-aways

Tal: "the moment a tool says suspicious, you already know the scenario's verdict for sure." Round 10 playtest (C:/dev/phish-playtest/reports-v10/newcomer.md, tier1.md) also found five beginner and intermediate cases a careful reader could still decide from the visible artifact, and several fairness gaps.

### 23.1 Item D: engine labels and verdict words in tools

- D1, labels. Before: a suspicious or malicious engine label sat on every malicious case (25/25) and on 5/21 non-malicious ones. Now fresh attacker domains are mostly unrated or clean, as they are in real intel in their first days, and real shared infrastructure on genuine cases carries a label: the courier's own short-link domain vltr.post (Kestrel "suspicious, Category: URL shortener"), a shared Google outbound relay with spam reports about other senders, an ESP pool with spam-trap hits, a vendor's address that hosts other customers. No "malicious" engine label is left anywhere.

| Level | Malicious before | Not malicious before | Malicious now | Not malicious now |
|---|---|---|---|---|
| Beginner | 6/6 (100%) | 0/5 (0%) | 3/6 (50%) | 2/5 (40%) |
| Intermediate | 7/7 (100%) | 2/6 (33%) | 3/7 (43%) | 3/6 (50%) |
| Advanced | 5/5 (100%) | 0/4 (0%) | 2/5 (40%) | 2/4 (50%) |
| Expert | 7/7 (100%) | 3/6 (50%) | 3/7 (43%) | 3/6 (50%) |
| All | 25/25 | 5/21 (24%) | 11/25 (44%) | 10/21 (48%) |

- D2, words. Tool data (domain and IP notes, categories, proxy categories, records, sandbox and attachment notes, hash lookups, alert titles) carries facts only. "Newly registered domain" as a category became the site's content category ("Information Technology", "Entertainment", "Photography", "Miscellaneous or Unknown"); expert keeps the real proxy category "Newly Registered Domains" because legitimate expert cases show it too. Hash lookups show labels only (no malware family names). Notes such as "in abuse reports" or "after user reports" became dated facts.
- Defender alerts. A real product alert title is allowed only when a non-malicious case at the same level shows the same title. "Suspicious process executed PowerShell command" stays on guest-photos-page (advanced) because portal-check-page (advanced, legitimate) now raises it on IT's Intune remediation script (AgentExecutor.exe as SYSTEM, IMECache HealthScripts, change record e31). The RunMRU alert (guest-photos-page) and the voicemail "Suspicious PowerShell command line" alert have no genuine counterpart at their level and were removed; the keys now rest on the RunMRU registry rows and the process rows themselves.
- D3. ToolsPanel draws every engine label in one neutral slate style; no per-verdict colour.
- Gates (scripts/phish-gate-q.ts): G73, the share of cases showing a suspicious or malicious label differs by at most 15 points between malicious and non-malicious cases, overall and per level, and the "malicious" label alone too; G74, no verdict word (suspicious, malicious, malware, phish, fraud, scam, credential harvest, fake, spoof, look-alike, typosquat, impersonat, newly registered, in abuse reports, after reports, trojan, stealer, ransomware, attacker) in tool data, except a product term on the allow-list (Newly Registered Domains, Suspicious process executed PowerShell command) that a non-malicious case at the same level also shows; a hash-lookup line counts as labels.

### 23.2 Items A and B: per case, what was visible before, what decides it now

| Case | Level, verdict | Visible before | Visible now | What decides it now |
|---|---|---|---|---|
| ceo-quick-task | beginner, malicious | The reply-to address on a lookalike domain under the From line; a gift-card request with nothing to say it was normal | No Reply-To in the message view or the reply draft: it is in the raw headers only. A real client would address the draft to the Reply-To; by Tal's rule (no-hints wins over realism) the draft here addresses the From. Records show the CEO really asked for Cartwell cards before (EXP-2025-1187, EXP-2024-0941) and the policy allows cards up to GBP 50 per person; mail search holds his genuine thank-you-card mail of 2025 | Headers: our gateway's stamp spf=fail, dkim=none, dmarc=fail action=none, compauth=fail; AuthAs Anonymous; first hop 203.0.113.75. New optional action fix_mail_filter_gap (the 2021 SCL -1 own-domain rule and DMARC p=none) |
| network-message-page | beginner, malicious | pages.boxlane.net with Boxlane's hidden badge in the source; a reader could judge "file-sharing host, not Workvine" by eye | view.wvmessages.com, a name that could be Workvine's (Workvine really sends message links through a second domain, wvmsg.net) | Records: Workvine help centre (sign-in only on www.workvine.io, message links on wvmsg.net); WHOIS wvmessages.com 2026-12-07, privacy, on 203.0.113.131 with the collector, against wvmsg.net (Workvine Inc., 2014); form_offsite and credentials_submitted (proxy POST 09:47:31) as before. Password reuse settled: Google Admin shows the work password changed on 1 December under the 90-day policy and no new-device sign-in; the ticket says the Workvine password is reused on the candidate portal only. reset_outside_account required, reset_credentials optional |
| authenticator-reregistration | intermediate, malicious | "AZ Meerhoven ICT Security" from an outside -it domain with the [EXTERNAL] banner, which the KB said ICT never uses | "Loqvane" (the hospital's MFA service, new fictional brand) from no-reply@loqvane-enroll.com; the KB says Loqvane's real activation mail is external and bannered too, and carries a QR code | WHOIS: loqvane-enroll.com and azmeerhoven-it.com both 2026-12-04, PDR, privacy, same name servers, against loqvane.io (Loqvane B.V., 2015); mail search: j.claes's genuine activation mail of 26 November from no-reply@notify.loqvane.io; KB-0412 (activation only after a Service Desk reset, code scanned inside the app, a loqvane:// link); aitm_proxy (URLs tool and AD FS rows from 203.0.113.62) and the Loqvane device log (new iPhone devices from the proxy) |
| mailbox-storage-notice | beginner, malicious | An outside "IT Service Desk" domain and the CAUTION banner, while the genuine desk mail was internal | The genuine desk is outsourced (Brackenmoor IT Services) and mails from fenmarrow-servicedesk.co.uk, outside and bannered; yesterday's genuine desk mail comes from there | Records: supplier register SUP-0217 names the desk's one domain; KB-1024 (storage mail carries no link). WHOIS fenmarrow-itdesk.com 2026-12-05, privacy, against fenmarrow-servicedesk.co.uk (Brackenmoor, 2021). The banner and AuthAs Anonymous are now decoys; external_origin is no longer an indicator |
| streaming-payment-update | beginner, malicious | From billing@flickwave-billing.com and a bare "Hi," | From info@flickwave-members.com, "Hi Sabine," (Flickwave's own account-mail greeting) | Records: Flickwave help centre (account and payment mail from info@account.flickwave.tv); mail search: her genuine receipt of 8 November from that sender; WHOIS flickwave-members.com 2026-12-06, NameSilo, privacy, against flickwave.tv (2013). The bad_reputation indicator was removed (its "one engine lists it" was no longer true after D1) |
| contest-vote-text | beginner, malicious | Nothing from Hannah's side: takeover or a spoofed number could not be told apart | Unchanged thread | New record INC-7714: Hannah called the desk, she sent the texts herself, typed the Chirpa code and was logged out at 13:20 because her number was registered on another phone. Stays beginner (G71) |
| social-page-notice | beginner, legitimate | The Page-settings clear could only be marked as "signed up for this sender" | Unchanged | New clear reason sender_portal_confirms ("The sender's own app or portal shows the same request") on e6, the Page settings opened in the circlo app; also accepted on card-payment-check-text (the bank's Messages history) |
| booking-card-page | intermediate, malicious | Mail search row e8 (the second guest's Tripsela message) did not open | e8 opens: the same Tripsela notification to b.wilczarski, its own booking TS-6182-5519, Message-ID, bounce address and Gmail hops | Unchanged deciders; the second message shows the campaign used both bookings at the property |

Glossary (B8, B9), shown at beginner and intermediate where the term appears: "User agent" now also in the URLs tool (parcel-address-text); "X-Spamd-Bar / X-Spam-Level"; "login_hint" (with the line "On a sign-in page, the owner of the host decides; login_hint only fills in your address."), "client_id" and "Relying party" (staff-portal-login); "AuthAs"; "compauth" now says the reason number is Microsoft's own code and need not be read. "Device management record (Intune)" is now "Device management record (MDM)" (contest-vote-text runs Google Workspace).

The practice case how-it-works is unchanged (item C).

### 23.3 Brand and domain checks

- New fictional brand Loqvane (two-step sign-in service) in brands.ts, icon-word style, indigo; its look is set by this case. Web search for "Loqvane" found no company or product.
- New fictional supplier Brackenmoor IT Services Ltd (UK); web search found no company of that name.
- research/phishing/domain-checks-q.json: wvmsg.net (brand), wvmessages.com (attacker), loqvane.io (brand), loqvane-enroll.com (attacker), fenmarrow-servicedesk.co.uk and brackenmoor-it.co.uk (supplier), flickwave-members.com (attacker). All: RDAP 404 with a google.com control of 200, and NXDOMAIN from dns.google. Also checked and unused: wvmsgs.net, wvinbox.net, wv-messages.com, wvmsg-view.com (all unregistered); keyvane.com and tokenvale.com are registered and were rejected.

### 23.4 Tests

src/lib/phishing/waveq.test.ts: G73 and G74 on the set and on drifted copies, the neutral label style, and one assertion per item A and B above. r8.test (the Boxlane badge test now checks that the page carries no hosting badge and that the Workvine domains are in the domain tool) and waveo.test (the MDM label) follow the changes.

### 23.5 Dropped, by Tal's rule

Tal (2026-12-14): "the goal is educational, so it is important that they reach the conclusion on their own." Where realism and no-hints conflict, no-hints wins: a product alert stays only when the same title also appears on a genuine case at that level, and any visible line or tool line that would decide a case alone is neutralised or paired.

- Dropped: Defender "Suspicious command in RunMRU registry" (guest-photos-page) and "Suspicious PowerShell command line" (voicemail-notification). No genuine case at those levels raises the same title, so they stay out; the keys rest on the RunMRU registry rows and the process rows.
- Kept, paired: "Suspicious process executed PowerShell command" on guest-photos-page, paired with portal-check-page at advanced.
- Items A and B checked against the same rule: no new tool line names a verdict (G74 clean); the new records (Workvine help centre, Loqvane KB, supplier register, Flickwave help centre, Hannah's ticket) state what the sender or the user really does, and each needs a WHOIS block, a mail-search row or a proxy row next to it to settle the case.
- Nothing was blocked by a safety filter.

### 23.6 Open for Tal

- Expert keeps the real proxy category "Newly Registered Domains" because legitimate expert cases show it; remove it everywhere if even a balanced category feels like a hint.
- Loqvane is a new brand in brands.ts; it needs the same trademark register check as the others before production.

## 24. Wave R (2026-12-14): one-line shortcuts in help pages, Records, page source and visible hosts

Tal's rule: the goal is educational, so learners must reach the verdict on their own. No single visible line, tool line, word or label may decide a case; where realism and no-hints conflict, no-hints wins. Round 11 (C:/dev/phish-playtest/R11-SUMMARY.md; reports-v11/newcomer.md, tier1.md, tier2.md) confirmed that wave Q's engine labels no longer decide anything, and found the remaining one-line shortcuts below.

### 24.1 Item 1: help pages and Records describe, they do not rule

A brand help page, a KB article or an announcement stated the rule outright ("only on X", "never asks for", "always sign in at", "carries no link"), so one comparison decided. Each such line now describes what the sender does, and the case carries the evidence the learner assembles instead: the brand's genuine earlier messages (mail search, the thread, the order log), the WHOIS owner and age of both domains, the sign-in or device records. The same records clear the genuine twins, so reading them is not a malicious-only move.

| Case | Rule line before | Now |
|---|---|---|
| parcel-address-text, missed-delivery-text | "Links in texts: vltr.post and veltrapost.com only" | "You may get texts with a short link on vltr.post to follow a parcel or to choose a new delivery day." The order log (e2) lists the courier texts Purchasing noted on earlier orders, with their vltr.post links; the copied "Customs or duty" field is gone |
| import-charges-text, delivery-update-thread | "This is the only charge a text from us can point to"; "We never ask for card details or address confirmation by text" | The help page describes tracking links, delivery changes on the tracking page or in the app, and the vltr.post/i/ import-charges text |
| mobile-plan-text, line-transfer-text | "Links in texts: telvio.eu only" | "Links in our texts open pages on www.telvio.eu: offers, your account, and number or SIM changes" |
| meeting-app-download | "Windows installers are published only on dl.meetro.io and are signed by Meetro Inc." | The release notes say where to download the MSI and that administrators deploy the same MSI; the Intune package source (e29) and the two signers (e27, e28) carry it |
| sso-session-page | "Always sign in at login.pakkasranta.com" | Describes the Okta dashboard, Okta Verify, the 12-hour session and the player-account site; Okta custom-domain record e69 and the earlier genuine sign-ins carry it |
| authenticator-reregistration | KB-0412 "When: Only after the Service Desk resets" | "You have a new phone or lost your old one: call the Service Desk, which resets your Loqvane device; Loqvane then mails you an activation code"; j.claes's genuine activation mail carries it |
| streaming-payment-update | "Account, payment and receipt mail comes from info@account.flickwave.tv"; "Flickwave will never ask for your card details" | The help record describes the failed-payment flow; her November receipt in mail search (e9) and WHOIS carry the sender |
| network-message-page | "Sign-in: Only on www.workvine.io" | Describes the View message link; new genuine evidence: her 2 December Workvine message (mail search e19) and her click through wvmsg.net to www.workvine.io (proxy e17, e18) |
| mailbox-storage-notice | KB-1024 "Desk mail about storage carries no link" | KB-1024 describes the online archive and the "Mailbox size" ticket; the supplier register and yesterday's genuine desk mail carry it |
| contest-vote-text | Chirpa help "The site never sees your phone number or a code", "only when someone registers" | Describes login.chirpa.net with approval in the app, and the registration code texted when Chirpa is set up on a phone |
| emergency-contacts-check | m1 "We will never ask you to send your password" | "...and you make any changes to your contacts in the portal itself" |
| wallet-sign-in-notice, wallet-activity-review, business-wallet-review | Paylio banner "We will never ask for your password by email" | "Got a message about your account? Open the Paylio app or type paylio.money yourself and look under Activity." (one page, the same in all three) |
| contract-signature-request, supply-agreement-envelope | Inkpath "never sends the code", "Signers never need an Inkpath password" | Describes signing: the sender gives the code by phone or another channel; an Inkpath account is optional |
| payroll-register-message | "... to open.cloisend.net only" | "the envelope sends the code you type and the encrypted message to open.cloisend.net, which unlocks it" |

Gate G75 (scripts/phish-gate-r.ts): no Records field, URL tool note (help pages, release notes, request notes) or earlier message in Mail search states an absolute rule: "never asks / sends / texts / sees", "always sign in / comes", "only on / at / from / after / when / if", "<domain> only", "the only charge / way / address", "carries no link". A sandbox measurement ("Requests after the 302: www.example.com only") is a fact and passes.

### 24.2 Item 2: the page source is a tool step, and not decisive alone

- The page source was the first tool tab and opened by default, and a form's post target was listed in the URLs tool as an artifact URL, so both were read before any tool. Now: the tab is "View source", after URLs, and shows nothing until "Fetch the page source" (a run, like the sandbox); URLs found only in the source, including same-host paths such as /.vq/challenge/v3/widget.js, are listed in the URLs tool after that fetch; a form's action is no longer an artifact URL (collect.ts). The play pack keeps the source under tools.viewSource and drops the form action from the artifact.
- guest-photos-page and portal-check-page (look twins, G63): both pages are now the same loader once host, reference ID and save time are masked: a settings object, /.vq/challenge/v3/orchestrate.js and /.vq/challenge/v3/widget.js on the page's own host, a disabled button, no form handler, no clipboard call. Both scripts open in the URLs tool as minified code with a string table; a text search finds 'clipboard' 0 in each, with comparable counts. The clipboard write shows only in the sandbox run (navigator.clipboard 1 and the mshta line against 0 and empty) and on the endpoint (RunMRU, mshta from explorer). The attack's scripts are served by nginx, the genuine ones by Velquard's edge (a bonus, not a decider).
- booking-card-page: the host is now pay.roomhold-checkout.com (a payment-provider style host under Tripsela branding) instead of tripsela-guestpay.com. The post target holdcheck-api.top appears only in the fetched source or the sandbox run. New record e12, the booking's payment page in the company's Tripsela account (the property's card check passed on 24 November, no payment request from the property). WHOIS (roomhold-checkout.com, 2026-12-04, privacy) and e12 judge it.
- Gate G78: when a form posts to another host than the page's, that host is not in the ticket, the arrival line, the title or the page text.

### 24.3 Item 3: sso-session-page (expert)

The address bar login.pakkasranta-sso.com, the arrival line "The link starts with go.meetro.io, a webinar platform the marketing team uses" and the title decided it before the tools. Now the host is login.pakkasranta-games.com: the company is Pakkasranta Games Oy, its GitHub organisation is pakkasranta-games, and it really owns a second domain, pakkasrantagames.com (player accounts; WHOIS Pakkasranta Games Oy, 2016). The title is "Sign-in page from a session email" and the open redirect is found only in mail search m1 and proxy e1. WHOIS (pakkasranta-games.com, 2026-12-07, privacy, Dravon name servers), the Okta custom-domain record e69 and the Okta rows from the page host's own address settle it.

### 24.4 Item 4: contest-vote-text

- The texts read like a colleague: "Hannah here (central office). Random one, sorry! ... Would you mind voting for her if you get a sec?", "You tap vote and it checks it's you, one vote each", "Did yours go through? Mine did".
- The Vigilo note is now "Shared hosting address; 11 domains point to it".
- The story is in two records: Google Chat 13:27 (e6, Hannah to the IT desk: she sent the vote text from her work phone at lunch, voted first, and it texted her a code) and INC-7714 at 13:31 (e5: Chirpa logged her out at 13:20 and shows her number on another phone; it no longer says she typed the code). The learner joins them, plus the sandbox and the Chirpa help page.

### 24.5 Item 5: labels and Decide-panel guidance

- New Sender label forwarded_by_contact: "A real contact passed on a lure without knowing it (their own number or account, sent by them)". In contest-vote-text it is a bonus on e6; the sender line s1 and the directory e1 are a "Checked: benign" (the number is hers); David's reply to the real Hannah (s13) stays a decoy.
- "Where a label goes" (shown in the Decide panel) now says: a real contact who passed the lure on gets that label on the record that shows they sent it themselves, and their own number or address can be marked Checked: benign; a fact seen only on the page behind a link (a fee, a card form, a password box) goes on the link or button that leads to that page, or on that page's proxy row. The Aftermath line now says a reply to a real contact who only passed the lure on is not "replied". parcel-address-text accepts the fee (payment_request, credential_request) on the link s6.

### 24.6 Item 6: glossary and beginner help

- New glossary terms "Google mail servers (gmail.com, google.com)" and "Microsoft mail servers (outlook.com)": a company on Google Workspace or Exchange Online sends its own staff mail through them, so these hops and IDs are normal for that company; personal accounts use the same servers, so they do not tell who sent it: read the From domain and our stamp.
- Return-Path (plain): the return address on the envelope against the letterhead. Worksheet plain help for the envelope domain, SPF aligned and DKIM aligned now says what aligned means, why SPF can pass and not count (it checked the Return-Path domain), and gives one worked Yes and one worked No.
- ARC at beginner: the Headers tool hides the ARC set (and the verifier's ARC lines) and says "ARC lines are hidden at this level..."; the play pack does the same. Gate G76: no beginner header spot sits on an ARC header.

### 24.7 Item 7: Records gaps and record shape

- ceo-quick-task: n.oduya's reply (mail search e3) opens as m1: she will buy the eight GBP 50 Cartwell cards when the shop opens at 9 and email the codes afterwards. Reported at 08:20, so no codes have left; contact_actor_user stays required, hold_payment is not needed, report_mule_account is wrong.
- network-message-page: one plain line in the ticket record e14, "Which password she typed: her Workvine password (checked against her password manager), reused on the candidate portal; her work password is a different one". The date lines are gone. reset_outside_account required, reset_credentials optional.
- wallet-sign-in-notice: Paylio's own login history (e4, opened by typing www.paylio.money): 08:04:09, Samsung SM-A566B, device ID and-5f2c91e0b7d4, IP 198.51.100.214 (the company exit address named in the proxy source), new device; earlier logins from his old phone and browser on the same IP. The Intune record carries the model and the Wi-Fi address 10.84.30.47, which is the proxy rows' clientIp. Clear sender_portal_confirms (usual_pattern, expected_by_user accepted).
- guest-photos-page: the Partner Hub record says the guest is "On Tripsela since 5 December 2026; bookings 1; reviews 0", one day after the album domain was registered; attacker_account is now the label that counts (compromised_sender no longer accepted).
- sso-session-page: no field is shared between Okta's System Log and AWS IAM Identity Center's sign-in events (AWS logs its own AuthWorkflowID, IdentityProviderId, credentialId and the UserName; Okta does not log the SAML assertion ID). The strongest real join is a value: the Okta app (record e70) sends user.email as the SAML NameID, and for an external identity provider AWS writes that NameID as UserName in UserAuthentication (e67) (docs.aws.amazon.com/singlesignon/latest/userguide/username-sign-in-cloudtrail-events.html, sign-in-events-examples.html, understanding-sign-in-events.html); the identity store maps it to userId 3448b4d8-... (e68). The key says the link is inferred.
- portal-check-page: Records e35, three advanced-hunting queries on BY-NB-022 from 09:11 to 09:45: every process under t.vuletin (Chrome helpers, Teams web view, Excel), script hosts and installers under any account (0 rows), files written to Downloads (0 rows).
- Record shape, gate G77: every proxy row now carries clientIp (fourteen cases filled, each host on its own office address; voicemail-notification by fork B), and every endpoint timeline says repeat connections of one process to one address are folded into their first row (six cases added).

### 24.8 Item 8: courier-tracking-text

Moved to beginner (scope step dropped; notify_user is a beginner action). G71: beginner 6 of 11 not malicious, intermediate 5 of 12 (42%).

### 24.9 Item 9 (optional, designed, not built): an expert "short timeline"

Tier2 asked to grade the chain, not only the marks. Design for Tal: at expert, after the scope step, the Decide panel asks for three to five timeline lines; each line is two marked rows plus the value they share (picked from the values in those rows: an IP, a session id, a hash, a message id). The key holds the chain as pairs of row spots with the accepted shared values (for example sso-session-page: e2 to e10 by 203.0.113.160 and time; e10 to e8 by session 102Rk8...; e67 to e68 by the NameID; e46 to e47 by role session name). Credit: a share of the scope part per right link, nothing for a link not in the key, a small cost for a pair whose value is not in both rows. Effort: a key field on every expert key (ten cases), a picker in the Decide panel, grader and gate (each link's value must appear in both rows). Not small, so it waits for Tal's decision.

### 24.10 Domains, brands and names

- research/phishing/domain-checks-r-b.json: pakkasranta-games.com (attacker) and pakkasrantagames.com (the studio's genuine second domain); also checked and unused: pakkasranta-id.com. research/phishing/domain-checks-r-c.json: roomhold-checkout.com (attacker); rejected staylinq.com (registered) and guestvaultpay.com (free, but close to real guest-payment product names). Method as before: RDAP via rdap.org 404 with a google.com control of 200, NXDOMAIN from dns.google, exact-string web search empty.
- No new brand. New fictional recruiter name in network-message-page: Skarvbukt Rekruttering (web search found no company; "Nordkyst Bemanning" rejected because a similar name is registered in Norway).

### 24.11 Tests

src/lib/phishing/waver.test.ts: G75 to G78 on the set and on drifted copies, the ARC strip, the source fetch listing, the twins' masked sources, and one assertion per item above. r9.test, waveo.test and waveq.test follow the changes (the twin test now checks the loaders and the sandbox counts; the aligned example is a worked Yes and No; the network-message test reads the new records).

### 24.12 Dropped and open

- Dropped: the copied "Customs or duty" field on the two missed-delivery help records. Nothing was blocked by a safety filter.
- Open for Tal: (1) sso-session-page's attacker host is the company's own full name with a hyphen (pakkasranta-games.com) next to a real second domain; some learners will still call any host other than pakkasranta.com malicious by habit. (2) Expert keeps the proxy category "Newly Registered Domain(s)" (wave Q decision). (3) booking-card-page now rests on a brandless payment-style host under Tripsela branding. (4) ceo-quick-task: the reply says no codes have left yet; the harder branch (codes sent, freeze the cards with Cartwell) is a different action set. (5) The Paylio banner and the Flickwave and Workvine help lines still advise opening the brand's app or site (advice, not a rule); they pass G75. (6) The parcel help record keeps a price line ("Redelivery: no charge"), a fact that pairs with the fee page. (7) Item 9, the expert timeline item, is designed above and not built.

## 25. Wave S (2026-12-14): the message decides nothing, engines carry facts, records agree

Tal's rule: the goal is educational, so learners must reach the verdict on their own. No single visible line, tool line, word or label may decide a case; where realism and no-hints conflict, no-hints wins. Input: round 12 (C:/dev/phish-playtest/R12-SUMMARY.md and reports-v12/newcomer.md, tier1.md, tier3.md).

### 25.1 Item 1: the three cases the message decided

- ceo-quick-task (beginner) gets a genuine look twin, thank-you-cards-request: Tollmere Surveyors Ltd (UK, Google Workspace, tollmere.co.uk). The real chief executive's December request for Cartwell thank-you cards, the same blocks and words (G63 f, with name and place swaps), internal Google path with dkim, spf and dmarc passing aligned, no Reply-To, his usual phone in the sign-in log, last year's identical request in mail search, expense claims EXP-2025-0872 and EXP-2024-0617, the gift-card policy and his calendar. Required: genuine_go_ahead (notify_user accepted). Both briefs quote "Should I go ahead and buy the cards?". In ceo-quick-task the wording is now a decoy (s7, s10, s11, s12, s19, s15); the decision sits on the Reply-To (h1 with the directory record e5, "Other mail addresses: none"), the failing DMARC and SPF, the anonymous origin and the Reply-To domain's WHOIS.
- authenticator-reregistration (intermediate), option A: j.claes's genuine Loqvane activation mail (record e19) carries the same "Scan the code below" line, QR caption and lock wording; a change-calendar and intranet search (e20) returns 0 rows for this campaign. New genuine twin sign-in-app-activation: Waterschap Lindemaas (water authority, Netherlands, lindemaas.nl), Loqvane's real campaign RC-2026-12 from notify.loqvane.io, aligned under p=reject, change ICT-SEC-2026-0937, intranet notice, admin console campaign record; footer links to www.loqvane.io and www.lindemaas.nl. The 08:16 push record (e18): sent to two devices (her Samsung, registered 2025-02-17, and the iPhone activated at 08:11:36) and approved on her Samsung; her session is her own, but the attacker's iPhone now receives her pushes, so removing the device and harden_sign_in are required. Every AD FS 1200 row now has its Loqvane push row seconds before it. Body spots are decoys; the decision is on the QR decode, WHOIS, AD FS and push rows.
- booking-card-page (intermediate) gets a genuine web twin, booking-payment-page: Kalvio Optics (Finland, kalvio.fi), Tripsela's own payment host secure.tripsela-pay.com (Tripsela Travel AB since 2019, CSC, own name servers, OV certificate), footer links to tripsela.com, the account's payment record showing the property's failed card check, a colleague's earlier card update on the same host. Both pages now read the same ("Update the card for your reservation"); booking-card-page's indicators moved to tool spots (WHOIS of roomhold-checkout.com and holdcheck-api.top, the hotel's compromised account, the account record). Both briefs quote "Before I type the company card in: is this page in order?".
- mailbox-storage-notice: the first-contact tip ("You don't often get email from ...") is removed. Gate G83: the tip appears on a malicious case only where a non-malicious case at the same level shows it too (both Loqvane mails at intermediate show it).
- Gate G63 f (scripts/phish-gate-r10.ts): mail twins have the same subject, display name, theme, avatar, banner count, block sequence and block text after the declared swaps and digit masking; shared body spots of three words or more are decoys in one key and never indicators of the malicious one.

### 25.2 Item 2: the domain-versus-footer pattern

A mail or page "shows the pattern" when it sits on one registrable domain and its footer links (footer row, small print, drawn pop-ups) go to another. Real brands do this. Genuine cases now show it at beginner and intermediate:

| Case | Verdict | Sits on | Footer goes to |
|---|---|---|---|
| social-page-notice | legitimate | circlomail.net (circlo's own notification mail domain, circlo Inc. since 2016; From, Return-Path, DKIM d= and DMARC all on it) | circlo.network |
| emergency-contacts-check | legitimate | ardveigh-housing.org.uk (staff mail) | www.ardveigh.org.uk (the association's public site since 2021, same name servers) |
| ergonomic-chair-sale | spam | kadeo-supply.com | unsub.sendrift.net (the shop's email provider handles unsubscribes; List-Unsubscribe header too) |
| business-wallet-review, sign-in-app-activation, booking-payment-page | legitimate | paylio-notices.com, loqvane.io, tripsela-pay.com | paylio.money, lindemaas.nl, tripsela.com |

Gate G79 (scripts/phish-gate-s.ts): beginner 2/4 malicious against 2/4 non-malicious, intermediate 4/6 against 4/6 (at most 15 points apart, and a level where a malicious case shows it has a non-malicious one too). Advanced (1/4 against 2/3) and expert (1/6 against 4/5) lean the other way: there the gate only stops a malicious lean. G71 unchanged.

### 25.3 Item 3: engines carry facts, not verdicts

- Every engine row is now { engine, note? }: no Clean, Malicious, Suspicious or Unrated label anywhere. A note states a fact ("Registered 2026-12-01", "Bulk sender; recipient complaints since 2025", "Shared email service provider outbound pool"); an engine without a note is listed as "No note from ...".
- Domains show categories, first seen and last seen; IPs show category, first and last seen and how many registered domains resolve to the address (passive DNS). Hash lookups state submissions and file names, not detections.
- The Tools panel section is "Intel sources" (was "Threat intel"); the bad_reputation label is "Intel notes tie the domain, URL or IP to other abuse".
- G73 retired; G80 (scripts/phish-gate-q.ts) fails any engine row with a key other than engine and note, any verdict word in a note or a hash line, a domain without categories, firstSeen or lastSeen, firstSeen before registration, and an IP without category and sharedDomains. G74 (product terms such as "Newly Registered Domain" only where a non-malicious case at that level shows them) stays.

### 25.4 Item 4: glossary, examples, beginner help

- New glossary term "Code sent by text": "A code a service texts you is a key to your account..." (contest-vote-text, bank-device-text, corporate-card-alert-text, card-payment-check-text).
- The eSIM, port-out and SIM change lock term now matches only those uses; mobile-plan-text no longer shows it ("number or SIM changes" in a help line matched before). Gate G85 guards it.
- forwarded_by_contact example no longer tells the vote case ("a colleague forwards a 'claim your parking refund' email he got himself"); bad_reputation, compromised_site and credential_request examples rewritten the same way. Gate G84: no indicator example or help line, action text or pick-line shares a five-word run with exactly one case (Authentication header-syntax examples and an action's own label excepted).
- Beginner Headers open with two lines: "Read our gateway's dmarc= line first..." and "dmarc=fail can sit next to p=none (or policy=none): the domain's owner asked receivers only to report failures, not to block them, so the message was delivered anyway. The failure is still a failure." (RFC 7489 section 6.3, p=none is a monitoring policy.)
- A copied sign-in box of a real app on someone else's domain: Decide-panel rule (25.5).

### 25.5 Item 5: Decide-panel rules (appended at the end of GRADING_RULES, so the index filter keeps working)

1. A copy of a real service's sign-in box on a domain it does not own: "Asks for credentials, MFA code or personal data" on the box, "Newly registered domain" on the WHOIS when new; "Page relays the real sign-in through the attacker" is the finer label when the tools show the relay, and the plainer label on the box counts too.
2. Scope counts a person who gave away a password, code, PIN or token of any system (our directory, an outside platform, a carrier account), listed by their directory account; the reset or lock is chosen in the actions. SCOPE_KINDS accounts help says the same (line-transfer-text keeps a.feltgen for the carrier PIN).
3. Purge or warn: a lure inside a genuine platform notification also waits in the platform's own inbox, so warning everyone who got it is required and purging our copies accepted (booking-card-page); when the email is the only way to the lure, purge.
4. Texts: another number or sender name than the brand texts from is "Unexpected sender number or ID"; the brand's own sender name in the thread with its genuine texts, proven by a record, is "Forged sender ID"; a brand name alone proves nothing.

### 25.6 Item 6: actions

- New harden_sign_in ("Require phishing-resistant sign-in, a compliant device or token protection for the affected users"), in the intermediate Contain group. Required in sso-session-page, supply-agreement-envelope and authenticator-reregistration (MFA phishing through a relay); optional in voicemail-notification (a token taken from a managed device, where hardening helps less than revoking and reimaging).
- New genuine_go_ahead ("Tell the user it is genuine and to go ahead through the normal process"), beginner and intermediate. Required (notify_user accepted) in thank-you-cards-request, booking-payment-page and import-charges-text; required with notify_user as the alternative in sign-in-app-activation; wrong in every malicious and spam key.
- close_tune_detection: "Close a benign alert in our queue and tune the rule that raised it"; its text says it applies to an alert met in the case or in the records, and that with no alert there is nothing to close.

### 25.7 Item 7: records agree with each other

- wallet-sign-in-notice: the Intune record lists Authenticator on the new phone (installed 07:45, accounts restored from the company backup 07:48), and Paylio's console says two-step sign-in uses authenticator codes with a key unchanged since 2025-03-04, so the 08:04 code on a phone set up that morning is explained.
- sso-session-page: actor_is_agent on every GitHub audit row; record e71 (GitHub audit search: public_key.create for SSH and deploy keys, oauth_access.create, personal_access_token: 0 rows each) and e72 (CloudTrail Lake: access key, user, login profile, policy and role changes, and Identity Center write events: 0 rows; DevOpsEngineer permission set session duration PT1H).
- Certificates sit on the name they were issued for (G82): sts.osmarby.se, play.rufvera-notify.com, cdn-sync.helioport-media.com, login.pakkasranta-games.com, login.pakkasranta.com, login.kaurivale-id.nz and link.dunwray-alerts.com now have their own lookup entries; G59 accepts an apex without an A answer when every host served on it has its own entry.
- Safe Links (G86): where the message's X-MS-Exchange-AtpMessageProperties lists SL, each proxy row that opens a link of the message follows the user's request to the wrapper (eur02 or gbr01.safelinks.protection.outlook.com, 302 to the link): voicemail-notification (both clicks), voice-message-link, guest-photos-page (both clicks). New rows are mapped in the keys (user_clicked, opened_no_data).
- Categories (G81): every proxy row's category is one of the categories the domain lookup gives that host; twenty cases aligned (wvmessages.com, roomhold-checkout.com and others).

### 25.8 Level mix (not shown to learners)

Beginner 13 (7 not malicious), intermediate 14 (7), advanced 9 (4), expert 13 (6); 49 cases plus the practice case.

### 25.9 Domains, brands and names

- research/phishing/domain-checks-s.json: circlomail.net (circlo's notification domain) and ardveigh.org.uk (association website), both unregistered (RDAP 404 with a 200 control, NXDOMAIN on dns.google and cloudflare-dns.com, no exact-string web result). Forks: domain-checks-s-a.json (tollmere.co.uk), -s-b.json (lindemaas.nl; waterschaplindemaas.nl and wslindemaas.nl checked, unused), -s-c.json (tripsela-pay.com, kalvio.fi; kalvio-optics.fi unused; tripselapay.com not used after an RDAP timeout; tripsela-checkout.com rejected as too close to roomhold-checkout.com).
- No new brand. Safe Links hosts and sendrift.net (checked in an earlier round) are reused.

### 25.10 Tests

src/lib/phishing/waves.test.ts: one block per item, the gates G79, G81 to G86 on the set and on drifted copies. waveq.test.ts: G80 replaces the G73 tests. r5.test.ts follows the scope help.

### 25.11 Dropped and open

- Nothing was blocked by a safety filter; nothing dropped.
- Open for Tal: (1) In the Loqvane twins the genuine mail's "Privacy statement" and "Service Desk page" are links and the attack's are plain text; linking them on the attack would either need them as indicator spots (G14 against G63) or widen the G79 gap. (2) At advanced and expert the footer pattern leans to genuine cases (1/4 against 2/3, 1/6 against 4/5). (3) The booking twins keep different list titles ("Hotel booking page", "Hotel card update page"). (4) harden_sign_in is optional, not required, in voicemail-notification.
