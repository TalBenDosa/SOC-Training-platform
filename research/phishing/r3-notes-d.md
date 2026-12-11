# Round 3, designer D: notes for the lead

Three advanced email cases, all malicious, reworked. None was stopped by the safety filter. All three pass `PHISH_GATE_STRICT=1`. `tsc`, `vitest src/lib/phishing` and `eslint src/lib/phishing` are clean. The remaining strict failures are in other designers' cases: authenticator, sso, corporate-card.

In all three cases our stamp shows `spf=pass dkim=pass dmarc=pass compauth=pass`. Authentication passes for the domain that really sent the message, so the stamp cannot decide the verdict. The artifact passes a careful read: the right or plausible sender, no link-text mismatch, and no Reply-To in the reading pane.

## Organisation rows (unchanged organisations)

| Organisation | Case | Change to the CASE-DESIGN row |
|---|---|---|
| Elbquai Spedition | container-booking-reply | none |
| Brunnmatt Broker | voicemail-notification | mailPlatform now reads "Exchange Online (Switzerland region); cloud telephony from an outside provider" |
| Farmagros | supplier-remittance-update | none |

## New third parties, IPs and ASNs (designer D block)

| What | Value |
|---|---|
| Nordhavn Shipping's own Postfix server (partner of Elbquai) | mail.nordhavn-shipping.dk 198.51.100.222, AS64668 (Vesterhav Fiber A/S), Denmark |
| Nordhavn office line (Marta's usual submission client) | gw.nordhavn-shipping.dk 198.51.100.221, AS64668, Denmark |
| Rufvera AG, the cloud telephony provider of Brunnmatt | rufvera.ch; mta1.rufvera.ch 198.51.100.224 (SPF 198.51.100.224/31); web A 198.51.100.226; AS64669 (Rufvera AG), Switzerland; DKIM s=rv2026 |
| Felsrain, the compromised old real-estate domain | felsrain.ch, registered 2009, hosted at Helvenmail (AS64530, kept from the old case); replaces alpenrand-immobilien.ch |

Kept IPs from the old cases: 203.0.113.93 (Indonesian residential proxy), 203.0.113.86 and .87 (Coldharbor), 192.0.2.21 and .22 (Helvenmail), 203.0.113.104, .117 and .119, and 40.107.20.58 (EOP).

Domain checks are in `domain-checks-r3d.json`. I also tried these names and rejected them because they are registered: alpenrand.ch, ruftal.com, callvara.com, vocemo.com, tonvero.com. For the lead: please add Rufvera and Felsrain to CASE-DESIGN section 8. I may not edit that file.

## Authentication rows

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC |
|---|---|---|---|---|---|---|---|
| container-booking-reply | 198.51.100.222 | nordhavn-shipping.dk | nordhavn-shipping.dk | nordhavn-shipping.dk (nh2026) | pass, aligned | pass, aligned | quarantine, pass |
| voicemail-notification | 192.0.2.21 | felsrain.ch | felsrain.ch | felsrain.ch (hm2024) | pass, aligned | pass, aligned | none, pass |
| supplier-remittance-update | 40.107.20.58 | lindqvistmedical.se | lindqvistmedical.se | lindqvistmedical.se (selector1) | pass, aligned | pass, aligned | quarantine, pass |

## container-booking-reply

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

## voicemail-notification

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

## supplier-remittance-update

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

## Stopped

None.
