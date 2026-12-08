# Phishing Investigation: case design

Owner: soc-phishing-case-designer. Reviewed by soc-phishing-lead. Branch `feat/phishing-investigation`, local only.
"Today" in every case is Tuesday 2026-12-08. English only, no em dashes, no time estimates.

This file is the characterisation of the /phishing page: the level ladder, the indicator taxonomy per
channel and level, the decoys, the lure themes with their references, the authoring conventions, and the
coverage matrix of the 16 cases in `src/lib/phishing/cases/` (visible) and `src/lib/phishing/keys/` (answer).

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
| Web page | none | none | cert_issue, form_offsite, fake_browser_ui, prefilled_victim, aitm_proxy | beginner for form_offsite and prefilled_victim; advanced for cert and aitm; expert for fake_browser_ui |
| Context | unexpected_thread, odd_timing, mass_recipients | odd_timing | none | advanced for unexpected_thread (needs thread reading) |

Added to `types.ts` for this set (additive only):
- `spoofed_sender_id` (Sender): an alphanumeric sender ID or caller ID can be forged and then lands in the genuine thread on the phone. Needed for the expert bank text.
- `aitm_proxy` (Web page): the page relays the real sign-in through the attacker (Evilginx, Tycoon 2FA style). Needed for the punycode page.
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
| Genuine newsletter, genuine security notice, genuine courier text | Over-reporting cost: legitimate look-alikes are a large share of every reported-phish queue | fintech-forum-programme, crm-new-sign-in, courier-tracking-text |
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
- Impersonated brands are fictional: Veltra Post (courier, veltrapost.com, short domain vltr.post), Orvane Bank (orvanebank.de), Kadeo Office Supply, TelVanta (Dutch mobile carrier), Alpine FinTech Forum, Corvana (CRM SaaS), Filevane (file sharing), Lindqvist Medical Supplies AB (supplier), Nordhavn Shipping (forwarder), Postmeld (free webmail), Sendrift (email service provider). Our own drawn `logo` blocks only.
- Attacker domains are invented and never a real brand's typo.

Network data:
- Public addresses come from the documentation ranges the platform already uses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), never the office addresses of the companies (192.0.2.150/220/240/250, 198.51.100.220/240) except where a case deliberately shows a company's own egress.
- Received chain bottom-up in time; the sender's own hop in the sender's time zone, Microsoft or Google hops in UTC/PST as the platform writes them.
- Exchange Online headers use the real layout minus the verdict stamps: `X-MS-Exchange-Organization-*`, `X-Forefront-Antispam-Report` with `CIP`, `CTRY`, `SCL`, `SFV`, `CAT`, `DIR:INB`, `X-MS-Exchange-CrossTenant-*`. `CIP` is the sending IP of the worksheet.
- Google Workspace headers: `Delivered-To`, `X-Received`, `ARC-Seal` and `ARC-Message-Signature` from `google.com`, the `Received: from ... by mx.google.com` hop with the sending IP; no `ARC-Authentication-Results`, `Received-SPF` or `Authentication-Results`.
- The worksheet (`key.auth`) agrees with the headers and the DNS records in `tools.domains`: the sending IP is in the gateway hop and in `CIP`, SPF terms (`ip4`, CIDR, `a`, `include:` resolved in `tools.domains`) decide `spfAuthorizes`, the published DKIM key decides whether a signature can verify, the `_dmarc` record decides the policy. Forwarding is modelled honestly: the gateway hop is the forwarder's IP, and a footer or subject tag added after signing breaks the DKIM body hash.
- A fresh attacker domain: WHOIS `registered` = cert `notBefore` day or the day after = CT first-seen; reputation mostly `unrated`, at most one or two engines `suspicious`/`malicious` on day 1 to 3.
- Reputation engines (our own neutral names, always these five in this order): Arclight, Vigilo, Northwatch, Kestrel, Bastion.
- Attachment hashes: 64 lowercase hex, generated at random for this set, unique, never a real known hash.
- Every URL that appears in the artifact (link text that is a URL, link targets, buttons, QR payloads, form actions, SMS links, web address bar, BITB fake address) has a `tools.urls` entry. Every domain in those URLs plus every sender, Reply-To and Return-Path domain has a `tools.domains` entry.

Files:
- `cases/<id>.ts` exports `case_: PhishCase`; `keys/<id>.ts` exports `key: PhishKey`; both registered in their `index.ts` (aliased import).
- Spot ids: `s1..` artifact, `h1..` header lines, `a1..` attachments. Benign spots at least as many as indicator spots.
- Titles and briefs neutral (no verdict words: no "phish", "fake", "scam", "spam", "malicious", "legit", "suspicious").

## 6. The 16 cases

| # | id | Channel | Level | Company | Verdict | Theme | Required indicators (type) | Tool that proves |
|---|---|---|---|---|---|---|---|---|
| 1 | mailbox-storage-notice | email | beginner | nexacorp | malicious | Mailbox quota, credential harvest | lookalike_domain, external_origin, urgency, link_text_mismatch, no_https | URL (no TLS, subdomain trick), WHOIS |
| 2 | parcel-address-text | sms | beginner | globallogis | malicious | Parcel redelivery smishing | sender_number, url_shortener, urgency, payment_request | URL (shortener expansion), WHOIS |
| 3 | staff-portal-login | web | beginner | medcore | malicious | Plain-HTTP staff login | ip_literal_url, no_https, form_offsite, prefilled_victim | Page source, IP intel, WHOIS |
| 4 | ergonomic-chair-sale | email | beginner | globallogis | spam | Office-supply promo, forwarded copy | none (bonus: too_good, urgency, mass_recipients) | Headers (BCL, forward hop), DNS, URL chain, message trace |
| 5 | authenticator-reregistration | email | intermediate | medcore | malicious | MFA re-registration by QR (quishing) | qr_code, lookalike_domain, threat_consequence, new_domain | QR decode, WHOIS/CT |
| 6 | ceo-quick-task | email | intermediate | nexacorp | malicious | CEO gift cards | freemail_sender, reply_to_mismatch, payment_request, new_domain | Headers (Reply-To), WHOIS |
| 7 | courier-tracking-text | sms | intermediate | rocketstack | legitimate | Genuine courier update with brand short link | none | URL chain, WHOIS of short domain |
| 8 | mobile-plan-text | sms | intermediate | medcore | spam | Carrier promo to a non-customer | none (bonus: urgency, too_good) | URL chain, WHOIS |
| 9 | container-booking-reply | email | advanced | globallogis | malicious | Thread hijack, password ZIP with JS | unexpected_thread, display_name_spoof, password_archive, double_extension | Headers, attachment tool and sandbox |
| 10 | voicemail-notification | email | advanced | quantumbank | malicious | Voicemail lure, HTML smuggling to ISO/LNK, cloaked Play link | risky_attachment, display_name_spoof, external_origin, malicious_hash, new_domain (cloaked link) | Attachment tool and sandbox, headers, proxy log |
| 11 | sso-session-page | web | advanced | rocketstack | malicious | Open redirect to punycode AiTM sign-in, cloaked from the sandbox | lookalike_domain, new_domain, prefilled_victim, aitm_proxy | Punycode decode, CT/WHOIS, proxy log, IdP log, saved page source |
| 12 | fintech-forum-programme | email | advanced | quantumbank | legitimate | Newsletter with tracking links, external banner, SPF fail | none | Headers + DNS (SPF fail, aligned DKIM, DMARC pass), URL chain |
| 13 | supplier-remittance-update | email | expert | medcore | malicious | BEC bank change from a compromised supplier account | payment_request, unusual_request, reply_to_mismatch, new_domain | Headers (Reply-To), WHOIS, thread history |
| 14 | crm-new-sign-in | email | expert | rocketstack | legitimate | Genuine new-device notice | none | Headers, URL chain, IP intel (company egress) |
| 15 | shared-file-viewer | web | expert | quantumbank | malicious | Browser-in-the-browser SSO window | fake_browser_ui, form_offsite, new_domain, unusual_request | Page source, WHOIS/CT, company process (FIDO2 only) |
| 16 | corporate-card-alert-text | sms | expert | globallogis | malicious | Bank fraud-team impersonation for a payee code | spoofed_sender_id, credential_request, unusual_request | Thread history (earlier genuine texts) |

Totals: 9 email, 4 SMS, 3 web; 4 per level; 11 malicious, 3 legitimate, 2 spam; at least one non-malicious per level.

### Authentication outcome per email case (what the analyst must derive)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| mailbox-storage-notice | 203.0.113.41 | nexacorp-helpdesk.com | nexacorp-helpdesk.com | none | pass | none | SPF yes | no record | no result |
| ergonomic-chair-sale | 192.0.2.47 (forwarder) | bounce.kadeo-supply.com | kadeo-supply.com | kadeo-supply.com | fail | fail (body changed) | both yes | none | fail, delivered |
| authenticator-reregistration | 203.0.113.60 | medcorehealth-it.org | medcorehealth-it.org | medcorehealth-it.org | pass | pass | both yes | none | pass (wrong brand) |
| ceo-quick-task | 198.51.100.211 | postmeld.com | postmeld.com | postmeld.com | pass | pass | both yes | reject | pass (webmail) |
| container-booking-reply | 203.0.113.78 | brunvik-atelier.no | brunvik-atelier.no | brunvik-atelier.no | pass | pass | both yes | none | pass (compromised) |
| voicemail-notification | 192.0.2.21 | alpenrand-immobilien.ch | alpenrand-immobilien.ch | alpenrand-immobilien.ch | pass | pass | both yes | none | pass (compromised) |
| fintech-forum-programme | 198.51.100.206 | alpinefintechforum.ch | alpinefintechforum.ch | alpinefintechforum.ch | fail | pass | both yes | quarantine | pass (on DKIM) |
| supplier-remittance-update | 192.0.2.31 | lindqvistmedical.se | lindqvistmedical.se | lindqvistmedical.se | pass | pass | both yes | quarantine | pass (compromised) |
| crm-new-sign-in | 192.0.2.66 | notify.corvana.com | notify.corvana.com | corvana.com | pass | pass | both yes (relaxed) | reject (org domain) | pass |

Gap to close in a later round: no malicious case yet fails DMARC (an exact-domain spoof of a p=none partner would add the third direction).

### Coverage matrix (requested patterns)

| Pattern | Case(s) |
|---|---|
| Credential phishing with link mismatch | mailbox-storage-notice |
| QR / quishing (MFA notice) | authenticator-reregistration |
| Plain-HTTP login page | staff-portal-login (also mailbox-storage-notice link) |
| Newly registered look-alike domain, typo | mailbox-storage-notice, authenticator-reregistration, ceo-quick-task (Reply-To), supplier-remittance-update (Reply-To), shared-file-viewer |
| Newly registered look-alike domain, punycode / homoglyph | sso-session-page (`login.xn--rocketstck-6qi.io` = rocketstаck.io with Cyrillic a) |
| Reply-To mismatch | ceo-quick-task, supplier-remittance-update |
| BEC vendor bank change (compromised account) | supplier-remittance-update |
| Thread hijack | container-booking-reply |
| HTML smuggling and ISO/LNK | voicemail-notification |
| Password-protected archive | container-booking-reply |
| Open redirect abuse of a trusted site | sso-session-page |
| Browser-in-the-browser | shared-file-viewer |
| Parcel smishing with short link | parcel-address-text |
| Bank smishing asking for an OTP | corporate-card-alert-text |
| Legitimate marketing mail with tracking links and external banner | fintech-forum-programme |
| Legitimate real-vendor security notice that looks scary | crm-new-sign-in |
| Spam promo | ergonomic-chair-sale (email), mobile-plan-text (SMS) |

### Case notes (what each one teaches)

1. **mailbox-storage-notice**: "NexaCorp IT Helpdesk" from `nexacorp-helpdesk.com` (registered 2026-12-05) with our own external banner and the Exchange first-contact tip; link text shows `https://portal.nexacorp.com/mailbox/upgrade`, the target is `http://nexacorp-helpdesk.com.mailquota-upgrade.top/...` (subdomain trick, no TLS). SPF passes for the attacker's own domain, no DKIM, no DMARC record: pass is not trust.
2. **parcel-address-text**: Veltra Post brand on a random +44 mobile number, `sniplink.cc` short link expanding to `veltra-post-redelivery.com` (registered the day before) asking for a EUR 1.99 fee by card. Compare with case 7.
3. **staff-portal-login**: MedCore staff login served over HTTP from a raw IP; the form posts to `formrelay-sync.xyz`; the nurse's address is pre-filled from the tracked link. The proxy saw the POST, so credentials must be reset.
4. **ergonomic-chair-sale**: bulk promo through an email service provider, BCL 6, working unsubscribe and List-Unsubscribe; addresses taken from a business directory; 312 recipients. This copy went to the old gl-spedition.de address and was forwarded by the legacy host Mainhost, which kept the envelope and appended a footer: SPF fails (forwarder IP), DKIM fails (body hash), DMARC fails under p=none. The 297 direct copies pass. Junk it and tune the filter, no incident.
5. **authenticator-reregistration**: only a QR code, no clickable link (evades URL scanning); `medcorehealth-it.org` registered 2026-12-04 passes SPF, DKIM and DMARC for itself; the QR payload lands on an AiTM sign-in. Scans happen on phones, off the proxy: scope through sign-in logs.
6. **ceo-quick-task**: CEO display name on a free webmail account, Reply-To on `nexacorp-ceo.com` (registered 2026-12-05), gift-card codes "discreetly". Auth passes for the webmail provider.
7. **courier-tracking-text**: genuine Veltra Post text in the same thread as last month's genuine text; `vltr.post` is the brand's own short domain (registrant Veltra Post N.V., 2021) and lands on `veltrapost.com` tracking with no form. No payment, no data asked.
8. **mobile-plan-text**: TelVanta promo from short code 4411 to a non-customer; the link goes to the carrier's own established domain. Unwanted, not harmful.
9. **container-booking-reply**: reply quoting a real October thread with Nordhavn Shipping, sent from an unrelated compromised Norwegian mailbox with the partner's display name; encrypted ZIP with the password in the body; inside, `Booking_48817_docs.pdf.js` (JScript downloader) that the sandbox runs to fetch a DLL. Qakbot/Pikabot reply-chain pattern.
10. **voicemail-notification**: polished "QuantumBank Voice" notice from a compromised Swiss sender (auth passes for that domain, external origin); the `.html` attachment rebuilds an ISO from a base64 blob with JavaScript (HTML smuggling); ISO holds an LNK that runs `rundll32` on a hidden DLL. The Play button goes to msg.voxpath-relay.com, which sends the sandbox to www.quantumbank.ch; the reporter's Zscaler log shows her browser sent to media.helioport-media.com (1,482,915 bytes, the smuggler) and the C2 POSTs from 08:24. Isolate.
11. **sso-session-page**: page reached through an open redirect on a widely allowed webinar platform; address bar shows `login.xn--rocketstck-6qi.io` (Cyrillic a), Let's Encrypt cert from 2026-12-07, username pre-filled, page proxies the real `login.rocketstack.io` (AiTM). The artifact is the copy j.lee saved from his browser; the sandbox is cloaked (hosting egress sent to www.rocketstack.io, residential egress gets a CAPTCHA); the FortiGate log shows his POST to /api/v1/authn and the push verification on the homoglyph host, and Okta shows the session from the page's own IP.
12. **fintech-forum-programme**: genuine conference newsletter; tracking redirector `click.alpinefintechforum.ch` (CNAME to the ESP), external banner, early-bird deadline; Return-Path on the organiser's own domain whose SPF does not list the ESP (SPF fail), organiser's DKIM aligned and valid, DMARC pass under p=quarantine; domain from 2016, recipient registered for the 2026 forum.
13. **supplier-remittance-update**: reply in a genuine invoice thread from the real supplier account (SPF, DKIM, DMARC pass, aligned) asking to move EUR 86,420.00 to a Latvian account in another company name; Reply-To on `lindqvist-medical.se` (registered 2026-12-02); signature phone differs from the quoted genuine signature. Verify by the known phone number; tell the supplier.
14. **crm-new-sign-in**: Corvana new-device notice, aligned DKIM, links through Corvana's own tracking domain to `app.corvana.com`; the sign-in IP is RocketStack's own office egress 198.51.100.220 at the time the user was in the office. Leave it.
15. **shared-file-viewer**: Filevane-style viewer on `filevane-share.com` (registered 2026-12-06); "Continue with QuantumBank SSO" opens a window drawn inside the page showing `https://login.quantumbank.ch/...` with a padlock; the form asks for a password (QuantumBank signs in with FIDO2 keys only) and posts to `filevane-share.com`.
16. **corporate-card-alert-text**: forged "OrvaneBank" sender ID drops two texts into the genuine bank thread: a payment "on hold" and a "fraud officer" who will ask for the code. Between them, the genuine bank text says the code is to *approve a new payee* and must never be shared: the attacker already has the online-banking login. Verify with the bank by the number on the card, reset the banking credentials, look for how they were stolen.
