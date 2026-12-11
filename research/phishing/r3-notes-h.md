# Round 3, designer H: notes for the lead (2026-12-11)

Case: speakers-checkin-invite (NEW, expert, email, malicious): the device-code sign-in case from the R2 plan (section 4, "NEW expert malicious: device-code sign-in"). Designer F did not start it.
Acceptance on 2026-12-11: `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts` has no line for this case (the 5 FAILs left are authenticator-reregistration, sso-session-page and corporate-card-alert-text). `npx tsc --noEmit` is clean, `npx vitest run src/lib/phishing` gave 41 passed, and `npx eslint src/lib/phishing` is clean.
Files: `src/lib/phishing/cases/speakers-checkin-invite.ts`, `src/lib/phishing/keys/speakers-checkin-invite.ts`, one import line and one array line added to each index file, `research/phishing/domain-checks-r3h.json`, this file. Nothing else touched. types.ts is unchanged: the model already had everything the case needed.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Isbrevik Polar Institute | Research institute (polar and sea-ice research) | Norway | about 260 staff | Self-hosted Postfix with rspamd and Dovecot; Keycloak single sign-on (realm staff) | isbrevik.no | speakers-checkin-invite |

Banner (one per organisation): "EXTERNAL: This email comes from outside Isbrevik Polar Institute. Be careful with links, attachments and sign-in requests."
People (invented, Norwegian or Scottish, used nowhere else in the repo): h.brennvik (reporter, Sea Ice group), j.solbakk, e.mortensby; organiser Ailsa Corrigall (a.corrigall@larnmoor-congress.co.uk).
Third party (one-off fictional): Larnmoor Congress Services Ltd, Edinburgh, a conference organiser (larnmoor-congress.co.uk, registered 2013, own Postfix with Roundcube webmail at a UK host).
Brand: meetro (registry) appears only as a plain meeting link in a plain-text mail, with no meetro mail template, so the meetro mail look stays undefined. The meetro.io WHOIS/DNS block is copied byte for byte from sso-session-page.

## Network allocation used (block H: 203.0.113.234 to .254, AS64683 to AS64686)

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

## Authentication row

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC |
|---|---|---|---|---|---|---|---|
| speakers-checkin-invite | 203.0.113.236 | larnmoor-congress.co.uk | larnmoor-congress.co.uk | larnmoor-congress.co.uk (s=mail2026) | pass, aligned | pass, aligned | pass (p=quarantine) |

Stamp: rspamd at mx1.isbrevik.no (authserv-id mx1.isbrevik.no), placed above the `by mx1.isbrevik.no (Postfix)` hop, as Traunfeld University does. Verify signatures: derived, DKIM pass (key generated with node crypto, `b=`/`bh=` random). The earlier message m1 (19 November) has its own stamp in its raw headers (D6) and its own `b=`/`bh=`. Message-IDs are Roundcube's (`<32 hex>@sender domain>`), and the sender hop is Postfix ESMTPSA from localhost (webmail), so the headers carry no client IP.

## Deciding evidence

- The artifact passes every check. It is a plain-text mail from the organiser's own mailbox through the organiser's own server, with aligned SPF, DKIM and DMARC. It follows a genuine registration mail from the same address, which even announces a December speakers' check-in. It has no look-alike domain anywhere. Its only sign-in link is the institute's real Keycloak device page, `https://sso.isbrevik.no/realms/staff/device?user_code=BXQT-MZRW` (Keycloak's real verification URI form, `/realms/{realm}/device`, with `user_code` as in `verification_uri_complete`).
- The ticket is her own words only: no URL, no outcome words ("I followed the steps for the room screen... the screen never joined the meeting").
- The verdict is a join inside the sign-in log (Keycloak events), on client, session and code lifetime:
  - e18: 09:41:52 OAUTH2_DEVICE_AUTH for the public client mail-cli, from 203.0.113.241 (VPS, Stockholm, python-requests).
  - e21 to e23: 09:47:31 to 09:47:43, LOGIN, GRANT_CONSENT and OAUTH2_DEVICE_VERIFY_USER_CODE for mail-cli, from her laptop 10.71.14.37 with her Firefox. This was her first consent to mail-cli. The verification falls inside the 10-minute code lifespan (record e34).
  - e24: 09:47:46 OAUTH2_DEVICE_CODE_TO_TOKEN (Offline) for h.brennvik from 203.0.113.241, carrying session 46621846-... that her browser created at 09:47:31.
  - e25, e28, e30, e31: REFRESH_TOKEN (Offline) from the VPS every 5 to 10 minutes.
  - e19, e20 then e26, e27: two more codes requested at 09:43:09 and 09:44:27 (each 12 seconds before an invitation to j.solbakk and e.mortensby), which expired exactly at 600 seconds (`expired_oauth2_device_code`). This tells the analyst whose code she entered, and that nobody else's account is affected.
- Keycloak facts checked against the source (keycloak/keycloak main): event types OAUTH2_DEVICE_AUTH, OAUTH2_DEVICE_VERIFY_USER_CODE, OAUTH2_DEVICE_CODE_TO_TOKEN(_ERROR) and GRANT_CONSENT; error `expired_oauth2_device_code`; `authorization_pending` polls fire NO event, which is why the log shows no polling rows; the verification URL is `/realms/{realm}/device`. Keycloak events carry no user agent, so the source line says the SIEM adds it from the sso front-proxy log. Lead, please check that this wording is acceptable.

## Key summary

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

## Open for the lead

1. notify_partner is neither required nor wrong. The organiser's mailbox sent the lure through its own webmail. That points to a compromised partner mailbox, but our data cannot prove whether it was compromised or an insider. The brief's action list left it out, so I did too. If you want it required, it is a one-line change in the key.
2. reset_credentials is required as the brief asked, but its evidence is weak. The attacker never saw her password, and an offline token survives a reset unless the sessions and consent are revoked. The key's explain says so. revoke_downstream is the action that ends the access.
3. larnmoor-congress.co.uk (the whole organiser domain) is neutral for block_sender, neither a target nor a wrong target. Blocking the partner's domain for a few days is defensible either way.
4. CASE-DESIGN.md was not edited (it is not in my file rights). The organisation row, the brand use and the domain checks above are ready to copy into sections 5, 7 and 8.
