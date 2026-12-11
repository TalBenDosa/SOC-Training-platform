# Phishing Investigation: case design

Owner: soc-phishing-case-designer. Reviewed by soc-phishing-lead. Branch `feat/phishing-investigation`, local only.
"Today" in every case is Tuesday 2026-12-08. English only, no em dashes, no time estimates.

This file is the characterisation of the /phishing page: the level ladder, the indicator taxonomy per
channel and level, the decoys, the lure themes with their references, the authoring conventions, and the
coverage matrix of the 23 cases in `src/lib/phishing/cases/` (visible) and `src/lib/phishing/keys/` (answer).

---

## 1. Level ladder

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
- Current spread: beginner 7 (1 spam), intermediate 6 (1 spam, 1 legitimate), advanced 9 (3 legitimate), expert 1.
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
| 14 | voicemail-notification | email | advanced | Brunnmatt Broker (Switzerland) | internal voice service | malicious | risky_attachment, malicious_hash, display_name_spoof, external_origin, new_domain | Attachment tool and sandbox, headers, proxy log |
| 15 | sso-session-page | web | advanced | Pakkasranta Games (Finland) | company SSO (via meetro open redirect) | malicious | lookalike_domain, new_domain, prefilled_victim, aitm_proxy | Punycode decode, CT/WHOIS, proxy log, IdP log |
| 16 | fintech-forum-programme | email | advanced | Ersparniskasse Lindenau (Switzerland) | Alpine FinTech Forum | legitimate | none | Headers + DNS (SPF fail, aligned DKIM, DMARC pass), URL chain |
| 17 | membership-renewal-hold | email | intermediate | Tollmere Shipping (United Kingdom) | Cartwell (exact-domain spoof, in quarantine) | malicious | dmarc_fail, return_path_mismatch, link_text_mismatch, new_domain | Worksheet (DMARC fail under p=quarantine), WHOIS |
| 18 | wallet-sign-in-notice | email | advanced | Mercavia (Switzerland) | Paylio (genuine mail) | legitimate | none | Worksheet (aligned SPF and DKIM, p=reject), URL chain, device record and proxy rows |
| 19 | supplier-remittance-update | email | advanced | Farmagros (Denmark) | supplier thread | malicious | payment_request, unusual_request, reply_to_mismatch, new_domain | Headers (Reply-To), WHOIS, thread history |
| 20 | contract-signature-request | email | advanced | Trekvault Telematics (South Africa) | Inkpath (genuine e-signature request) | legitimate | none | Headers + DNS (aligned pass), URL chain, thread history, CRM, calendar |
| 21 | shared-file-viewer | web | advanced | Fondation Aubrelle (France) | Boxlane share clone with BITB window | malicious | fake_browser_ui, form_offsite, new_domain, unusual_request | Page source, WHOIS/CT, company process (FIDO2 only), Okta rows, proxy rows |
| 22 | corporate-card-alert-text | sms | expert | Isarkant Bau (Germany) | Orvane Bank | malicious | spoofed_sender_id, credential_request, unusual_request | Thread history (earlier genuine texts) |
| 23 | network-message-page | web | advanced | Fjordrekrutt (Norway) | Workvine sign-in on Boxlane Pages (legit host abused) | malicious | trusted_host_abuse, form_offsite, new_domain | Address bar host, page source, WHOIS/CT, proxy log |
Totals: 14 email, 5 SMS, 4 web; 7 beginner, 6 intermediate, 9 advanced, 1 expert; 17 malicious, 4 legitimate, 2 spam. Until Wave 4 the expert level has no non-malicious case.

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
