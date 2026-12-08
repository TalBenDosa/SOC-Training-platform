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

### Evidence rules (Tal, 2026-12-08)

The analyst proves things; no tool hands over a verdict.
- **Raw headers carry no verdict stamps.** No `Authentication-Results`, `ARC-Authentication-Results` or `Received-SPF` in any case. What stays: every `Received` hop, `Return-Path`, `DKIM-Signature` (with `d=` and `s=`), `ARC-Seal` / `ARC-Message-Signature` where the platform adds them, `Message-ID`, `Reply-To`, the platform's own `X-MS-Exchange-*` / `X-Forefront-Antispam-Report` lines.
- **Authentication worksheet (`key.auth`, every email case).** The analyst derives: the sending IP (the hop where the mail entered our gateway), the envelope domain (Return-Path), the From domain, the DKIM `d=` (or none), whether the envelope domain's SPF authorises the IP, whether the DKIM key exists and the signature verifies (stated by the case: a body changed after signing is visible in the headers or the body), relaxed alignment of both, the DMARC policy at `_dmarc.<From domain>` (falling back to the organisational domain), and the DMARC result = (SPF pass AND aligned) OR (DKIM valid AND aligned). `explain` walks through it hop by hop and record by record.
- **DNS publishes what the worksheet needs.** `tools.domains` holds the SPF TXT of every envelope domain and of every `include:` domain it uses (so the gate can resolve it), `dmarc` only where a record exists (no placeholder text: a missing record must look missing in the DNS tool), and `dkim: [{ selector, record }]` for every `d=`/`s=` whose key exists.
- **Indicators point at identifiers.** spf_fail / dkim_fail / dmarc_fail / return_path_mismatch spots sit on the Return-Path, the `DKIM-Signature d=`, the `Received` hop with the sending IP, or the From header. Facts that have no visible identifier (no signature at all, no DMARC record) live only in the worksheet.
- **Both directions in the set.** Malicious mail that passes everything (authenticator-reregistration: an attacker-owned look-alike with SPF, DKIM and DMARC aligned to the wrong brand; also every compromised-account case) and legitimate mail that fails something visible (fintech-forum-programme: SPF fail, DMARC pass on aligned DKIM; ergonomic-chair-sale: SPF fail plus DKIM body-hash failure after a forwarder added a footer, DMARC fail under p=none). "Auth fail = phishing" and "auth pass = safe" both lose points.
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
- `spoofed_sender_id` (Sender): an alphanumeric sender ID or caller ID can be forged and then lands in the genuine thread on the phone. Needed for the expert bank text.
- `aitm_proxy` (Web page): the page relays the real sign-in through the attacker (Evilginx, Tycoon 2FA style). Needed for the punycode page.
- `trusted_host_abuse` (Web page, engine e16d8a26): the page is published on a legitimate service the brand does not use (site builder, file share, forms), so the host has clean reputation and a valid certificate. Used in network-message-page; not in shared-file-viewer, whose host is the attacker's own fresh domain.
- Form blocks take `submitColor`: brand sign-in clones use the brand colour (Nimbus #1D4ED8 in staff-portal-login, Workvine #166534 in network-message-page). The company SSO clones (sso-session-page, the window in shared-file-viewer) keep the default because they copy the company page, not a registry brand.
- Block kind `popup`: a window drawn inside a web page (browser-in-the-browser) with its own fake title bar, fake address (`url`, `urlSpot`) and padlock (`secure`).
- `EmailArtifact.headerSpots?`: clickable header lines in the header viewer (`header` name + `match` substring), so SPF/DKIM/DMARC, Return-Path and Reply-To indicators have their own spot. Keys list the header spot and, where natural, the matching body spot (any one is a hit).

## 3. Decoys (benign things that look bad)

| Decoy | Why it is fine | Used in |
|---|---|---|
| External-sender banner on a genuine partner or vendor mail | Added by our own transport rule to every outside message; it says "outside", not "bad". | fintech-forum-programme, supplier-remittance-update, ergonomic-chair-sale |
| Click-tracking redirector of an email service (`click.<brand>`, `links.<brand>`) with a long encoded path | The real brand's own tracking subdomain (CNAME to its ESP); the chain ends on the brand's domain. | fintech-forum-programme, crm-new-sign-in, ergonomic-chair-sale |
| Brand-owned short domain in a text (`vltr.post`) | Registered by the brand, redirects only to the brand; `.post` is a sponsored TLD for postal operators. | courier-tracking-text |
| Deadline in a genuine message ("early-bird until 31 December", "out for delivery today") | Real businesses have deadlines; pressure plus an unusual request is the tell, not a date alone. | fintech-forum-programme, courier-tracking-text, mobile-plan-text |
| "Secure your account now" in a genuine security notice | Real vendors write this; the facts in the notice (IP, time, device) are what decide. | crm-new-sign-in |
| SPF/DKIM/DMARC all pass (now proven by the analyst, flagged on Return-Path, DKIM d= and the sending hop) | Pass proves who sent it, not that it is safe: attacker domains and compromised real accounts pass too. A decoy in the legit cases, a trap in the malicious ones. | many |
| SPF fail on a legitimate newsletter | The organiser's own domain is the envelope and its SPF record does not list its email provider; DKIM aligned passes, so DMARC passes. A sender configuration gap, not an attack. | fintech-forum-programme |
| SPF fail plus DKIM fail on a forwarded copy | Our legacy mail host forwards without rewriting the envelope (SPF checks the forwarder's IP) and appends a footer (the body no longer matches `bh=`). DMARC fails; the sender's p=none says deliver. The direct copies of the same campaign pass. | ergonomic-chair-sale |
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
| Voicemail lure with HTML smuggling and ISO/LNK | Microsoft Threat Intelligence "HTML smuggling surges" (Nov 2021); Qakbot and Bumblebee ISO/LNK delivery (Proofpoint 2022) | voicemail-notification |
| Open redirect on a trusted site, look-alike via punycode, AiTM page | Microsoft "Widespread credential phishing campaign abuses open redirector links" (Aug 2021); Xudong Zheng "Phishing with Unicode domains" (2017); Sekoia on Tycoon 2FA AiTM kit (2024) | sso-session-page |
| Browser-in-the-browser sign-in window | mr.d0x "Browser In The Browser (BITB) Attack" (Mar 2022); Google TAG reporting on Ghostwriter use of BITB (2022) | shared-file-viewer |
| Bank fraud-team impersonation asking for a one-time code | UK Finance Annual Fraud Report (impersonation scams); alphanumeric sender ID spoofing into the genuine thread | corporate-card-alert-text |
| Streaming subscription "payment declined" | Check Point Research brand phishing reports 2024 and 2025 (a streaming brand in the top ten most quarters); FTC consumer alerts on streaming billing phishing | streaming-payment-update |
| Social business-page "will be disabled" notice | Fake policy and copyright-violation notices to page admins (Trustwave SpiderLabs, Guardio Labs research 2023 to 2025) | social-page-notice |
| Payment wallet "unusual activity" through an ESP | APWG 2025 reports (payment services among the most targeted sectors); ESP abuse described by Proofpoint and Abnormal Security (2024) | wallet-activity-review |
| Messaging-app takeover by one-time code ("vote for my niece") | National CERT and police warnings on WhatsApp code-theft takeovers 2023 to 2025 | contest-vote-text |
| Exact-domain spoof of a marketplace, quarantine release request | Spoof intelligence and quarantine release guidance (Microsoft Defender for Office 365); DMARC adoption reports (M3AAWG, Valimail 2024 and 2025) | membership-renewal-hold |
| Professional-network message on a trusted publishing host | "Living off trusted sites" (Netskope Threat Labs Cloud and Threat Reports 2024 and 2025) | network-message-page |
| Genuine newsletter, genuine security notice, genuine courier text, genuine wallet sign-in alert | Over-reporting cost: legitimate look-alikes are a large share of every reported-phish queue | fintech-forum-programme, crm-new-sign-in, courier-tracking-text, wallet-sign-in-notice |
| Unsolicited bulk promos (email and SMS) | Spam is not phishing: different response (junk, filter tuning), no incident | ergonomic-chair-sale, mobile-plan-text |

Volumes and trends: APWG Phishing Activity Trends Reports 2025 (Q1 to Q4, apwg.org/trendreports): 853,244 attacks in Q4 2025, smishing up, QR use down 9% in Q4 after the Q1 surge. FBI IC3 2025 report: over one million complaints, about USD 20.9 billion losses.

## 5. Authoring conventions (all cases follow these)

World:
- The analyst's employer is one of the platform companies (`src/lib/sim/companyProfilesMeta.ts`), with its real domain, roster users (`first-initial.surname@domain`) and mail platform.
  - nexacorp.com (London, UTC+0): Exchange Online, tenant `66cda393-3e02-4c3c-ba9c-3a922c5b1602`, region GBRP265, MX `nexacorp-com.mail.protection.outlook.com`.
  - medcorehealth.org (Amsterdam, UTC+1): Exchange Online, tenant `768740b9-44ef-4d51-95aa-b8de0fb44774`, region EURPRD (AM/DB hosts), MX `medcorehealth-org.mail.protection.outlook.com`, Check Point at the edge.
  - globallogis.de (Frankfurt, UTC+1): Microsoft 365, tenant `062738da-ff32-4310-817a-678429717760`, region DEUP281 (FR hosts), MX `globallogis-de.mail.protection.outlook.com`, Cisco at the edge.
  - quantumbank.ch (Zurich, UTC+1): Microsoft 365, DMARC p=reject, tenant `8e255764-ac4c-4d52-a270-3746a0b6357e`, region CHEP278 (ZR hosts), MX `quantumbank-ch.mail.protection.outlook.com`; Okta custom domain `login.quantumbank.ch`; FIDO2 security keys only (no passwords at sign-in); Zscaler egress.
  - rocketstack.io (Tel Aviv, UTC+2): Google Workspace (ARC, `mx.google.com`), Okta custom domain `login.rocketstack.io`, office egress 198.51.100.220.
- Brands are fictional and come from the registry `src/lib/phishing/brands.ts` (section 7); each has its own drawn wordmark and one mail look reused in every case. No real brand name, logo, trade dress or real-brand typo on any artifact (legal memo, 2026-12-09).
- Attacker domains are typosquats, combo-squats or homoglyphs of the fictional brands only, and every domain is checked as in section 8.

Network data:
- Public addresses come from the documentation ranges the platform already uses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), never the office addresses of the companies (192.0.2.150/220/240/250, 198.51.100.220/240) except where a case deliberately shows a company's own egress.
- Received chain bottom-up in time; the sender's own hop in the sender's time zone, Microsoft or Google hops in UTC/PST as the platform writes them.
- Exchange Online headers use the real layout minus the verdict stamps: `X-MS-Exchange-Organization-*`, `X-Forefront-Antispam-Report` with `CIP`, `CTRY`, `SCL`, `SFV`, `CAT`, `DIR:INB`, `X-MS-Exchange-CrossTenant-*`. `CIP` is the sending IP of the worksheet.
- Google Workspace headers: `Delivered-To`, `X-Received`, `ARC-Seal` and `ARC-Message-Signature` from `google.com`, the `Received: from ... by mx.google.com` hop with the sending IP; no `ARC-Authentication-Results`, `Received-SPF` or `Authentication-Results`.
- The worksheet (`key.auth`) agrees with the headers and the DNS records in `tools.domains`: the sending IP is in the gateway hop and in `CIP`, SPF terms (`ip4`, CIDR, `a`, `include:` resolved in `tools.domains`) decide `spfAuthorizes`, the published DKIM key decides whether a signature can verify, the `_dmarc` record decides the policy. Forwarding is modelled honestly: the gateway hop is the forwarder's IP, and a footer or subject tag added after signing breaks the DKIM body hash.
- TLS certificates issued on or after 2026-03-15 are valid for at most 200 days (CA/Browser Forum Ballot SC-081v3; we write 199 days), and the certificate shown must be valid on the case date. Let's Encrypt certificates are 90 days. ctFirstSeen = notBefore day.
- DKIM  decodes to the Date header time or a few seconds before it, never after the first gateway hop.
- One organisation, one ASN: an AS number from 64512-64649 belongs to one fictional network across all cases. A provider (Sendrift, Hostvex) keeps one legal name, country and ASN in every case.
- One external-sender banner per company, word for word in every case: NexaCorp "[EXTERNAL] This message came from outside NexaCorp. Do not click links or open attachments unless you know the sender."; MedCore "[EXTERNAL] This message came from outside MedCore. Do not click links or open attachments unless you recognise the sender."; GlobalLogis "[EXTERNAL] This email originated outside GlobalLogis. Be careful with links and attachments."; QuantumBank "[EXTERNAL] This email comes from outside QuantumBank. Do not click links or open attachments unless you recognise the sender and know the content is safe."
- Users: a roster user keeps the roster title. When a case needs a department the roster does not have (Marketing, HR, Treasury), it uses a non-roster name (j.hoffmann, n.frei, s.roth), never a roster name with a new title, and never the same person in two incidents on the same day.
- SMS threads: the weekday matches the 2026 calendar; messages from the case day show "Today". UK phone numbers in artifacts come from the Ofcom drama range (07700 900000 to 900999).
- A fresh attacker domain: WHOIS `registered` = cert `notBefore` day or the day after = CT first-seen; reputation mostly `unrated`, at most one or two engines `suspicious`/`malicious` on day 1 to 3.
- Reputation engines (our own neutral names, always these five in this order): Arclight, Vigilo, Northwatch, Kestrel, Bastion.
- Attachment hashes: 64 lowercase hex, generated at random for this set, unique, never a real known hash.
- Every URL that appears in the artifact (link text that is a URL, link targets, buttons, QR payloads, form actions, SMS links, web address bar, BITB fake address) has a `tools.urls` entry. Every domain in those URLs plus every sender, Reply-To and Return-Path domain has a `tools.domains` entry.

Files:
- `cases/<id>.ts` exports `case_: PhishCase`; `keys/<id>.ts` exports `key: PhishKey`; both registered in their `index.ts` (aliased import).
- Spot ids: `s1..` artifact, `h1..` header lines, `a1..` attachments. Benign spots at least as many as indicator spots.
- Titles and briefs neutral (no verdict words: no "phish", "fake", "scam", "spam", "malicious", "legit", "suspicious").

## 6. The 23 cases

| # | id | Channel | Level | Company | Brand on the artifact | Verdict | Required indicators (type) | Tool that proves |
|---|---|---|---|---|---|---|---|---|
| 1 | mailbox-storage-notice | email | beginner | nexacorp | Nimbus 365 (typo "Nimbos 365") | malicious | lookalike_domain, brand_inconsistency, urgency, link_text_mismatch, no_https | URL (no TLS, subdomain trick), WHOIS |
| 2 | parcel-address-text | sms | beginner | globallogis | Veltra Post | malicious | sender_number, url_shortener, urgency, payment_request | URL (shortener expansion), WHOIS |
| 3 | staff-portal-login | web | beginner | medcore | Nimbus 365 sign-in clone | malicious | ip_literal_url, no_https, form_offsite, prefilled_victim | Page source, IP intel, WHOIS |
| 4 | ergonomic-chair-sale | email | beginner | globallogis | Kadeo Office Supply | spam | none (bonus: too_good, urgency, mass_recipients) | Headers (BCL, forward hop), DNS, URL chain, message trace |
| 5 | streaming-payment-update | email | beginner | medcore | Flickwave (typo "Flikwave") | malicious | brand_inconsistency, lookalike_domain, link_text_mismatch, no_https, urgency | URL (no TLS, card form), WHOIS |
| 6 | social-page-notice | email | beginner | globallogis | circlo (typo "cirlo") | malicious | brand_inconsistency, lookalike_domain, link_text_mismatch, urgency, credential_request | URL (password then code), WHOIS/CT |
| 7 | authenticator-reregistration | email | intermediate | medcore | internal IT | malicious | qr_code, lookalike_domain, threat_consequence, new_domain | QR decode, WHOIS/CT |
| 8 | ceo-quick-task | email | intermediate | nexacorp | Orbimail free webmail | malicious | freemail_sender, reply_to_mismatch, payment_request, new_domain | Headers (Reply-To), WHOIS |
| 9 | courier-tracking-text | sms | intermediate | rocketstack | Veltra Post | legitimate | none | URL chain, WHOIS of short domain |
| 10 | mobile-plan-text | sms | intermediate | medcore | Telvio | spam | none (bonus: urgency, too_good) | URL chain, WHOIS |
| 11 | wallet-activity-review | email | intermediate | rocketstack | Paylio (correct wordmark, combo-squat domain) | malicious | lookalike_domain, new_domain, link_text_mismatch, credential_request | WHOIS/CT, headers (ESP pool), URL |
| 12 | contest-vote-text | sms | intermediate | rocketstack | Chirpa (landing page) | malicious | credential_request, sender_number, new_domain, unusual_request | URL (code form), WHOIS, brief (unrequested code) |
| 13 | container-booking-reply | email | advanced | globallogis | partner thread | malicious | unexpected_thread, display_name_spoof, password_archive, double_extension | Headers, attachment tool and sandbox |
| 14 | voicemail-notification | email | advanced | quantumbank | internal voice service | malicious | risky_attachment, display_name_spoof, external_origin, malicious_hash, new_domain | Attachment tool and sandbox, headers, proxy log |
| 15 | sso-session-page | web | advanced | rocketstack | company SSO (via meetro open redirect) | malicious | lookalike_domain, new_domain, prefilled_victim, aitm_proxy | Punycode decode, CT/WHOIS, proxy log, IdP log |
| 16 | fintech-forum-programme | email | advanced | quantumbank | Alpine FinTech Forum | legitimate | none | Headers + DNS (SPF fail, aligned DKIM, DMARC pass), URL chain |
| 17 | membership-renewal-hold | email | advanced | nexacorp | Cartwell (exact-domain spoof, in quarantine) | malicious | dmarc_fail, return_path_mismatch, link_text_mismatch, new_domain | Worksheet (DMARC fail under p=quarantine), WHOIS |
| 18 | wallet-sign-in-notice | email | advanced | quantumbank | Paylio (genuine mail) | legitimate | none | Worksheet (aligned SPF and DKIM, p=reject), URL chain, Intune and proxy records |
| 19 | supplier-remittance-update | email | expert | medcore | supplier thread | malicious | payment_request, unusual_request, reply_to_mismatch, new_domain | Headers (Reply-To), WHOIS, thread history |
| 20 | crm-new-sign-in | email | expert | rocketstack | Corvana (genuine mail) | legitimate | none | Headers, URL chain, IP intel (company egress) |
| 21 | shared-file-viewer | web | expert | quantumbank | Boxlane share clone with BITB window | malicious | fake_browser_ui, form_offsite, new_domain, unusual_request | Page source, WHOIS/CT, company process (FIDO2 only) |
| 22 | corporate-card-alert-text | sms | expert | globallogis | Orvane Bank | malicious | spoofed_sender_id, credential_request, unusual_request | Thread history (earlier genuine texts) |
| 23 | network-message-page | web | expert | quantumbank | Workvine sign-in on Boxlane Pages (legit host abused) | malicious | trusted_host_abuse, form_offsite, new_domain | Address bar host, page source, WHOIS/CT, proxy log |

Totals: 13 email, 5 SMS, 5 web; 6 beginner, 6 intermediate, 6 advanced, 5 expert; 17 malicious, 4 legitimate, 2 spam; every level has at least one non-malicious case.

Typosquat ladder (Tal, 2026-12-08 / 2026-12-09), all on fictional brands:
- beginner: misspelled wordmark and display name plus an obvious look-alike domain (Nimbos 365 / nimbos365-mailcenter.com, Flikwave / flikwave-billing.com, cirlo / cirlo-security.net).
- intermediate: correct wordmark, combo-squat domain (paylio-resolution.com) or subdomain trick (mail.nimbus365.net.mailquota-upgrade.top).
- advanced: exact-domain spoof caught only by DMARC (cartwell.co.uk from trivanto-mail.com), homoglyph/punycode (xn--rocketstck-6qi.io).
- expert: a legitimate host abused (pages.boxlane.net), browser-in-the-browser on a fresh domain.

### Authentication outcome per email case (what the analyst must derive)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| mailbox-storage-notice | 203.0.113.41 | nimbos365-mailcenter.com | nimbos365-mailcenter.com | none | pass | none | SPF yes | no record | no result |
| ergonomic-chair-sale | 192.0.2.47 (forwarder) | bounce.kadeo-supply.com | kadeo-supply.com | kadeo-supply.com | fail | fail (body changed) | both yes | none | fail, delivered |
| streaming-payment-update | 203.0.113.83 | flikwave-billing.com | flikwave-billing.com | none | pass | none | SPF yes | no record | no result |
| social-page-notice | 203.0.113.88 | cirlo-security.net | cirlo-security.net | cirlo-security.net | pass | pass | both yes | none | pass (look-alike) |
| authenticator-reregistration | 203.0.113.60 | medcorehealth-it.org | medcorehealth-it.org | medcorehealth-it.org | pass | pass | both yes | none | pass (wrong brand) |
| ceo-quick-task | 198.51.100.211 | orbimail.io | orbimail.io | orbimail.io | pass | pass | both yes | reject | pass (webmail) |
| wallet-activity-review | 198.51.100.205 (ESP pool) | bounce.paylio-resolution.com | paylio-resolution.com | paylio-resolution.com | pass | pass | both yes (relaxed) | none | pass (combo-squat) |
| container-booking-reply | 203.0.113.78 | brunvik-atelier.no | brunvik-atelier.no | brunvik-atelier.no | pass | pass | both yes | none | pass (compromised) |
| voicemail-notification | 192.0.2.21 | alpenrand-immobilien.ch | alpenrand-immobilien.ch | alpenrand-immobilien.ch | pass | pass | both yes | none | pass (compromised) |
| fintech-forum-programme | 198.51.100.206 | alpinefintechforum.ch | alpinefintechforum.ch | alpinefintechforum.ch | fail | pass | both yes | quarantine | pass (on DKIM) |
| membership-renewal-hold | 203.0.113.94 | trivanto-mail.com | cartwell.co.uk | none | pass (unaligned) | none | no | quarantine | fail, quarantined |
| wallet-sign-in-notice | 192.0.2.141 | em.paylio.money | paylio.money | paylio.money | pass | pass | both yes (relaxed) | reject | pass (genuine) |
| supplier-remittance-update | 192.0.2.31 | lindqvistmedical.se | lindqvistmedical.se | lindqvistmedical.se | pass | pass | both yes | quarantine | pass (compromised) |
| crm-new-sign-in | 192.0.2.66 | notify.corvana.io | notify.corvana.io | corvana.io | pass | pass | both yes (relaxed) | reject (org domain) | pass |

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
| Legitimate look-alikes | courier-tracking-text, fintech-forum-programme, wallet-sign-in-notice, crm-new-sign-in |
| Spam | ergonomic-chair-sale, mobile-plan-text |

### Case notes (what each one teaches)

1. **mailbox-storage-notice**: Nimbus 365 quota notice in the Nimbus mail look, but the wordmark and display name read "Nimbos 365"; sender `nimbos365-mailcenter.com` (registered 2026-12-05); link text shows `https://mail.nimbus365.net/settings/storage`, the target is `http://mail.nimbus365.net.mailquota-upgrade.top/...` (subdomain trick, no TLS). SPF passes for the attacker's own domain, no DKIM, no DMARC record: pass is not trust.
2. **parcel-address-text**: Veltra Post brand on a random +44 mobile number, `sniplink.cc` short link expanding to `veltra-post-redelivery.com` (registered the day before) asking for a EUR 1.99 fee by card. Compare with case 9.
3. **staff-portal-login**: Nimbus 365 sign-in clone (Nimbus favicon and theme, MedCore organisation name) served over HTTP from a raw IP; the form posts to `formrelay-sync.xyz`; the nurse's address is pre-filled from the tracked link; after the POST the kit bounces to the real `login.nimbus365.net`. The proxy saw the POST, so credentials must be reset.
4. **ergonomic-chair-sale**: bulk promo through an email service provider, BCL 6, working unsubscribe and List-Unsubscribe; addresses taken from a business directory; 312 recipients. This copy went to the old gl-spedition.de address and was forwarded by the legacy host Kornwerk, which kept the envelope and appended a footer: SPF fails (forwarder IP), DKIM fails (body hash), DMARC fails under p=none. The 297 direct copies pass. Junk it and tune the filter, no incident.
5. **streaming-payment-update**: Flickwave payment-declined notice in the Flickwave look with the wordmark "Flikwave"; `flikwave-billing.com` (registered 2026-12-06); link text `flickwave.tv/account/billing`, target a plain-HTTP card form; 118 recipients; SPF pass for itself, no DKIM, no DMARC record.
6. **social-page-notice**: circlo "page will be disabled" notice to the GlobalLogis page admin, "cirlo" in the wordmark and sender; `cirlo-security.net` passes SPF, DKIM and DMARC (p=none) for itself; the appeal page asks for the password, then the login code.
7. **authenticator-reregistration**: only a QR code, no clickable link (evades URL scanning); `medcorehealth-it.org` registered 2026-12-04 passes SPF, DKIM and DMARC for itself; the QR payload lands on an AiTM sign-in. Scans happen on phones, off the proxy: scope through sign-in logs.
8. **ceo-quick-task**: CEO display name on a free Orbimail account, Reply-To on `nexacorp-ceo.com` (registered 2026-12-05), gift-card codes "discreetly". Auth passes for the webmail provider.
9. **courier-tracking-text**: genuine Veltra Post text in the same thread as last month's genuine text; `vltr.post` is the brand's own short domain (registrant Veltra Post N.V., 2021) and lands on `veltrapost.com` tracking with no form. No payment, no data asked.
10. **mobile-plan-text**: Telvio promo from short code 4411 to a non-customer; the link goes to the carrier's own established domain `telvio.eu`. Unwanted, not harmful.
11. **wallet-activity-review**: polished Paylio "unusual activity" notice with the correct wordmark and the exact Paylio look; `paylio-resolution.com` (registered 2026-12-06) sent through the Sendrift ESP pool with an aligned bounce subdomain and its own DKIM, so SPF, DKIM and DMARC all pass; the button goes to a sign-in form on the same fresh domain. The look is not the proof; the domain age is.
12. **contest-vote-text**: unknown +44 7700 900461 number claims to be a colleague and asks for a vote for a niece's drawing; the vote page asks for the phone number and the 6-digit Chirpa code; the unrequested code text in the brief proves a takeover attempt. Messaging account takeover by one-time code.
13. **container-booking-reply**: reply quoting a real October thread with Nordhavn Shipping, sent from an unrelated compromised Norwegian mailbox with the partner's display name; encrypted ZIP with the password in the body; inside, `Booking_48817_docs.pdf.js` (JScript downloader) that the sandbox runs to fetch a DLL. Qakbot/Pikabot reply-chain pattern.
14. **voicemail-notification**: polished "QuantumBank Voice" notice from a compromised Swiss sender (auth passes for that domain, external origin); the `.html` attachment rebuilds an ISO from a base64 blob with JavaScript (HTML smuggling); ISO holds an LNK that runs `rundll32` on a hidden DLL. The Play button goes to msg.voxpath-relay.com, which sends the sandbox to www.quantumbank.ch; the reporter's Zscaler log shows her browser sent to media.helioport-media.com (1,482,915 bytes, the smuggler) and the C2 POSTs from 08:24. Isolate.
15. **sso-session-page**: page reached through an open redirect on the meetro meetings platform; address bar shows `login.xn--rocketstck-6qi.io` (Cyrillic a), Let's Encrypt cert from 2026-12-07, username pre-filled, page proxies the real `login.rocketstack.io` (AiTM). The artifact is the copy j.lee saved from his browser; the sandbox is cloaked (hosting egress sent to www.rocketstack.io, residential egress gets a CAPTCHA); the FortiGate log shows his POST to /api/v1/authn and the push verification on the homoglyph host, and Okta shows the session from the page's own IP.
16. **fintech-forum-programme**: genuine conference newsletter; tracking redirector `click.alpinefintechforum.ch` (CNAME to the ESP), external banner, early-bird deadline; Return-Path on the organiser's own domain whose SPF does not list the ESP (SPF fail), organiser's DKIM aligned and valid, DMARC pass under p=quarantine; domain from 2016, recipient registered for the 2026 forum.
17. **membership-renewal-hold**: Cartwell membership notice in the Cartwell look, From `membership@cartwell.co.uk` exactly, sent by `mta2.trivanto-mail.com` (203.0.113.94) with that domain in the Return-Path and no DKIM; SPF passes only for trivanto-mail.com, so DMARC fails under Cartwell's p=quarantine and the mail sits in quarantine; the user asks for release; links go to `plusrenew-uk.com` (registered 2026-12-06). Do not release.
18. **wallet-sign-in-notice**: genuine Paylio sign-in alert in exactly the same layout as case 11; Paylio's own `mta-21.em.paylio.money` (192.0.2.141, inside SPF 192.0.2.136/29), DKIM d=paylio.money s=pl2026, DMARC p=reject pass; links through `click.paylio.money` to `www.paylio.money`; Intune enrolment and the Zscaler record place the sign-in on the user's new phone at the reported minute. Tell the user it is genuine.
19. **supplier-remittance-update**: reply in a genuine invoice thread from the real supplier account (SPF, DKIM, DMARC pass, aligned) asking to move EUR 86,420.00 to a Latvian account in another company name; Reply-To on `lindqvist-medical.se` (registered 2026-12-02); signature phone differs from the quoted genuine signature. Verify by the known phone number; tell the supplier.
20. **crm-new-sign-in**: Corvana new-device notice, aligned DKIM, links through Corvana's own tracking domain `links.corvana.io` to `app.corvana.io`; the sign-in IP is RocketStack's own office egress 198.51.100.220 at the time the user was in the office. Leave it.
21. **shared-file-viewer**: Boxlane share clone on `boxlane-share.com` (registered 2026-12-06); "Continue with QuantumBank SSO" opens a window drawn inside the page showing `https://login.quantumbank.ch/...` with a padlock; the form asks for a password (QuantumBank signs in with FIDO2 keys only) and posts to `boxlane-share.com`.
22. **corporate-card-alert-text**: forged "OrvaneBank" sender ID drops two texts into the genuine bank thread: a payment "on hold" and a "fraud officer" who will ask for the code. Between them, the genuine bank text says the code is to *approve a new payee* and must never be shared: the attacker already has the online-banking login. Verify with the bank by the number on the card, reset the banking credentials, look for how they were stolen.
23. **network-message-page**: Workvine sign-in clone published on Boxlane Pages (`pages.boxlane.net`, a clean 2012 domain with a valid certificate), reached from a recruiter message; the form posts to `inmail-relay.top` (registered 2026-12-07); Zscaler proves the POST. Reputation of the host is clean, so the proof is the brand that does not match the host and the off-site form. Block the page path and the collector, not boxlane.net; report it to Boxlane.

## 7. Fictional brands and their mail looks (one look per brand, reused in every case)

Registry: `src/lib/phishing/brands.ts` (legal memo `research/phishing/legal/TRADEMARK-CASELAW-he.md`, 2026-12-09: no real brands, no real-brand typos). Every brand's genuine domain is used the same way in every case it appears in.

| Brand | Genuine domain(s) | Mail look (theme) | Button | Logo | Footer |
|---|---|---|---|---|---|
| Nimbus 365 | nimbus365.net (login.nimbus365.net, mail.nimbus365.net, help.nimbus365.net) | page #eef2f7, white card, system font, 600 px | rect #1D4ED8 | brandmark left, blue hero band under it | Privacy, Help Centre; "Nimbus Software Ltd., 12 Larkfield Row, Dublin 2, Ireland" |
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

Not in the registry but used as one-off fictional organisations (no drawn mark, `logo` block): Corvana (CRM, corvana.io), Kadeo Office Supply, Alpine FinTech Forum, Lindqvist Medical Supplies, Nordhavn Shipping, Sendrift (email service provider).

## 8. Domain checks (2026-12-09)

Method: for every domain a case uses (genuine fictional-brand domains, attacker domains, infrastructure domains), an RDAP query through rdap.org (HTTP 404 = not registered) plus a live DNS NS lookup through 8.8.8.8 and 1.1.1.1 (ENOTFOUND = not delegated). RDAP through rdap.org gives no answer for .io, .co, .ch, .de and .eu, so for those the NS lookup decided. Exact-string web searches for the new attacker domains returned no pages about them. A domain had to be both unregistered by RDAP (where available) and undelegated in DNS.

Clear (not registered, no DNS) on 2026-12-09: flickwave.tv, circlo.network, orbimail.io, cartwell.co.uk, paylio.money, workvine.io, boxlane.net, inkpath.net, meetro.io, telvio.eu, chirpa.net, nimbus365.net, tripsela.com, veltrapost.com, vltr.post, orvanebank.de, corvana.io; flikwave-billing.com, cirlo-security.net, nimbos365-mailcenter.com, mailquota-upgrade.top, paylio-resolution.com, kidsart-vote.com, plusrenew-uk.com, trivanto-mail.com, inmail-relay.top, workvine-inbox.com, boxlane-share.com, veltra-post-redelivery.com, sniplink.cc, formrelay-sync.xyz, kornwerk-mail.de, helvenmail.ch, hostvero-dns.net, sendrift.net, alpenrand-immobilien.ch, alpinefintechforum.ch, alpstein-vv.ch, kadeo-supply.com, brunvik-atelier.no, gl-spedition.de, helioport-media.com, lindqvist-medical.se, lindqvistmedical.se, medcorehealth-it.org, nexacorp-ceo.com, nordhavn-shipping.dk, voxpath-relay.com, xn--rocketstck-6qi.io, dravonhost.net, hostinglane-dns.net, hostvex-dns.net, strovia-cloud.net, nordreg-dns.se, ilanfiber.net, ilanfiber.net.il (rdns only; re-checked 2026-12-09: not delegated, while net.il itself resolves).

Found registered by someone else and replaced in this pass: postmeld.com (now orbimail.io), mainhost.de (now kornwerk-mail.de), webinarly.com (now meetro.io), helvetiamail.ch (now helvenmail.ch), corvana.com (now corvana.io), filevane.com (now boxlane.net, the registry brand), hostvero.net (now hostvero-dns.net), telvanta.net (dropped with the Telvio rebrand). Also registered, so not used as brand domains: flickwave.com/.net, circlo.com/.net/.io/.app/.club/.chat/.social/.org, orbimail.com/.net, cartwell.com/.store/.shop, paylio.com/.net/.io/.org/.app/.co.uk, workvine.com/.net, inkpath.com/.io, boxlane.com, meetro.com/.app, telvio.com/.net/.nl, chirpa.com/.app, nimbus365.com.

Open (platform-wide, not changed here): the company-world domains nexacorp.com, quantumbank.ch and rocketstack.io are registered by third parties (nexacorp.com is listed for sale; quantumbank.ch and rocketstack.io have live delegations). They are used across the whole platform, so a change belongs to the platform owner, not to this page.

Real-world data that remains on purpose (infrastructure, never on the artifact as a brand): Exchange Online header layout and host names for the company tenants, Google Workspace headers for RocketStack, public registrar names (NameSilo, Gname, NameCheap, MarkMonitor, PublicDomainRegistry, Hostinger), certificate authorities (Let's Encrypt, DigiCert), and browser user-agent strings in proxy logs.
