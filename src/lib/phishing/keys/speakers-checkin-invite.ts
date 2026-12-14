import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "speakers-checkin-invite",
  verdict: "malicious",
  summary:
    "Device code phishing (OAuth 2.0 device authorization grant, RFC 8628) run against our own Keycloak. Nothing in the message is forged: it came from the conference organiser's own mailbox through the organiser's own server (SPF, DKIM and DMARC pass and align), " +
    "it follows a genuine registration mail from the same address, and its only sign-in link is a public short link (sniplink.cc) that opens our real device page, https://sso.isbrevik.no/realms/staff/device, with the code filled in. The trap is what the code belongs to. " +
    "At 09:41:52 a script on a Swedish VPS (203.0.113.241, AS64683 Kolsvik Datacenter AB) asked our Keycloak for a device code for mail-cli, the public client that terminal mail programs use for IMAP and SMTP. " +
    "Twelve seconds later the invitation carrying that code reached h.brennvik inside a 'room check-in' link; the same VPS asked for two more codes at 09:43:09 and 09:44:27, each followed by an invitation to j.solbakk and e.mortensby. " +
    "At 09:47 she signed in on our device page from her own laptop, consented to mail-cli (her first consent to that client) and verified the code. Three seconds later the VPS, which had been polling, exchanged the code for her tokens, including an offline refresh token, and has refreshed them every five to ten minutes since. " +
    "The two other codes expired unused exactly ten minutes after they were requested (the realm's device code lifespan), so only her account is in the attacker's hands. " +
    "The join is in the sign-in log alone: same client (mail-cli), the code lifetime (requested 09:41:52, verified 09:47:43, inside ten minutes), and the session id: the device page reused her own browser session 0754e9bc (opened by her webmail sign-in at 07:58, still alive, exactly as the room screen reused her session on Monday), and the VPS carried that id from 09:47:46. " +
    "The mail server log shows what the token was for: three seconds after the exchange the VPS logged in to Dovecot IMAP as h.brennvik with XOAUTH2 and in one session fetched 1,146 messages (186 MB), the whole mailbox; after each refresh it logged in again and picked up only the new mail. It deleted and moved nothing, and Postfix shows no submission as h.brennvik from the VPS: her only submission is her own report through webmail at 10:21. Her research mail has been copied; nothing was sent in her name through our server. " +
    "Her password never left our own sign-in page; what has to go is the offline session and the mail-cli consent (a password reset on top is accepted, not required), then block the VPS, clean up the two unused invitations and tell the organiser that the mailbox is in someone else's hands. " +
    "Proven or inferred: Keycloak writes no user code into its device events (OAUTH2_DEVICE_AUTH and OAUTH2_DEVICE_VERIFY_USER_CODE carry the client, the scope and the session, not the code), so which of the three codes went to which colleague rests on the order of the mails and the ten-minute code lifespan, an inference to state as one. Her own chain is proven: her verify event and the offline token share session 0754e9bc, and the token was redeemed from the address that asked for the codes.",
  indicators: [
    {
      spots: ["e24", "e25", "e28", "e30", "e31"], type: "account_misused", weight: "required", decides: true, followUp: true, accept: ["odd_timing", "token_granted"],
      explain:
        "Tokens for h.brennvik were issued to, and are being refreshed by, a VPS in Stockholm, not her laptop. The code-to-token row carries the session id her own browser created two seconds earlier, so it is her sign-in that the VPS cashed in. " +
        "refresh_token_type=Offline means the token outlives her browser session: it keeps working for 30 days of use unless the offline session or the consent is revoked. A password reset alone does not end it.",
      proof:
        "Sign-ins: 09:47:46 OAUTH2_DEVICE_CODE_TO_TOKEN for h.brennvik, client mail-cli, from 203.0.113.241 (AS64683 Kolsvik Datacenter AB, Stockholm) with session 0754e9bc-9440-4503-a959-95cdaab13301, her own browser session (webmail LOGIN 07:58 from 10.71.14.37), which the device page reused at 09:47:31; " +
        "REFRESH_TOKEN (Offline) from the same IP at 09:52:51, 10:02:56, 10:13:02 and 10:23:07. IP lookup: VPS hosting range in Sweden. Records: mail-cli tokens open IMAP and SMTP.",
    },
    {
      spots: ["e37", "e38", "e39", "e40", "e41", "e42", "e44", "e45", "e50", "e51"], type: "account_misused", accept: ["data_accessed"], weight: "required", followUp: true,
      explain:
        "What the stolen token did. Dovecot writes an imap-login line for every sign-in (user=, method=, rip= the client address, session=) and a Disconnected line with the session's counters when it ends. " +
        "Three seconds after the code-to-token exchange the VPS logged in to IMAP as h.brennvik with XOAUTH2, the mail-cli token, and in that one session fetched 1,146 message bodies, 186 MB: a full copy of her mailbox. After every refresh it logged in again and fetched only what was new. deleted=0, expunged=0 and trashed=0 in every session: nothing was removed. " +
        "Postfix has no submission with sasl_username=h.brennvik from 203.0.113.241; her only submission is her own report through webmail (client webmail.isbrevik.no, 10.71.2.15) at 10:21. Scope this as mail read and copied, not mail sent as her.",
      proof:
        "Audit (mail.log): Dec  8 09:47:49 imap-login: Login: user=<h.brennvik>, method=XOAUTH2, rip=203.0.113.241, session=<Ns9Fq1sLPMvLx/H9>; 09:52:41 imap(h.brennvik)<48211><Ns9Fq1sLPMvLx/H9>: Disconnected: Logged out ... deleted=0 expunged=0 ... body_count=1146 body_bytes=186233918; " +
        "further logins from 203.0.113.241 at 09:52:53, 10:02:58, 10:13:04 and 10:23:08, one to two seconds after the REFRESH_TOKEN rows from the same IP, each with body_count 0 or 1. Postfix submission lines: only 10:21:13 client=webmail.isbrevik.no[10.71.2.15], sasl_method=XOAUTH2, sasl_username=h.brennvik, delivered to soc@isbrevik.no.",
    },
    {
      spots: ["e18", "e19", "e20", "e26", "e27"], type: "odd_timing", weight: "required", decides: true, accept: ["account_misused", "bad_reputation", "device_code_consent"],
      explain:
        "In the device flow the 'device' asks for the code and later collects the token. Here the device is a script on a hosting network abroad (python-requests), not a room screen on 10.71.40.0/24 and not the compute cluster at 10.71.8.10. " +
        "It asked for three mail-cli codes within three minutes, each just before an invitation landed, and its two unused codes expired exactly at the 10-minute lifespan. The invitation timing and the code timing are one operation.",
      proof:
        "Sign-ins: OAUTH2_DEVICE_AUTH for mail-cli from 203.0.113.241 at 09:41:52, 09:43:09 and 09:44:27 (mail search: invitations delivered 09:42:04, 09:43:21, 09:44:40); OAUTH2_DEVICE_CODE_TO_TOKEN_ERROR expired_oauth2_device_code at 09:53:10 and 09:54:28. " +
        "Records: device code lifespan 10 minutes; rooms-display screens sit on 10.71.40.0/24, mail-cli runs on workstations and login1.hpc (10.71.8.10).",
    },
    {
      spots: ["e21", "e22", "e23"], type: "credentials_submitted", weight: "required", accept: ["credential_request", "token_granted", "user_clicked"],
      explain:
        "She entered the code on our device page, signed in and granted mail-cli access to her mail. The page and the sign-in were real, which is the point of the technique: she approved an outside device. " +
        "GRANT_CONSENT shows it was her first consent to mail-cli, a terminal mail client she does not use; the room screens she used on Monday belong to rooms-display, which needs no consent.",
      proof:
        "Sign-ins: 09:47:31 LOGIN, 09:47:43 GRANT_CONSENT (openid email imap smtp offline_access) and OAUTH2_DEVICE_VERIFY_USER_CODE for mail-cli, all from her laptop 10.71.14.37 with her Firefox, session 0754e9bc-9440-4503-a959-95cdaab13301 (her webmail session from 07:58, reused by the device page). Records: mail-cli requires consent, rooms-display does not.",
    },
    {
      spots: ["s9", "s10"], type: "device_code_consent", weight: "required", accept: ["unusual_request", "call_to_action", "credential_request"],
      explain:
        "The direction is backwards. A room screen shows its own code and the person in the room types that code on our device page. Here an outside organiser mails a check-in link that already carries a code, and the steps behind it are our sign-in and a consent, so whoever generated the code, not a room screen, receives the sign-in. The mail never says so: only the URL tool's redirect shows where the link lands. " +
        "RFC 8628 section 5.4 describes exactly this remote phishing of the device flow. Our device page link with a user_code filled in is the same move as the device-login links in the public device code campaigns.",
      proof: "Message body: 'open the room check-in link below on your laptop and follow the steps there' with https://sniplink.cc/Rk4mT9; URL tool: 301 to https://sso.isbrevik.no/realms/staff/device?user_code=BXQT-MZRW, our device page; Records: rooms-display screens show the code themselves.",
    },
    {
      spots: ["s10"], type: "url_shortener", weight: "bonus",
      explain: "The check-in link is a public short link. Only the redirect shows where it opens: our own device page with the attacker's code already filled in. A room screen never needs a link from outside; it shows its own code.",
      proof: "URL tool: https://sniplink.cc/Rk4mT9, 301 to https://sso.isbrevik.no/realms/staff/device?user_code=BXQT-MZRW. Domain lookup sniplink.cc: category URL shortener.",
    },
    {
      spots: ["e2", "e3", "t1"], type: "mass_recipients", weight: "bonus",
      explain: "Three session 3 speakers got their own copy within three minutes, each with its own code. The attacker had the speaker list, most likely from the organiser's mailbox.",
      proof: "Mail search: deliveries to h.brennvik, j.solbakk and e.mortensby at 09:42:04, 09:43:21 and 09:44:40; message trace: 3 recipients.",
    },
    {
      spots: ["s1"], type: "compromised_sender", accept: ["unexpected_thread"], weight: "bonus",
      explain: "Ailsa Corrigall is the real organiser and this is her real mailbox: the same address and server as her genuine registration mail of 19 November, written in the organiser's own Roundcube webmail. " +
        "Someone else is typing in it: the mail carries device codes that a VPS requested seconds before each delivery. Tell the organiser their mailbox is compromised; the speaker list they hold is what the attacker used.",
    },
    {
      spots: ["s7", "s11"], type: "urgency", weight: "bonus",
      explain: "A device code lives ten minutes, so the lure needs the reader to act now: a call starting eight minutes after delivery and a check-in link 'set up for this morning's session only'.",
    },
  ],
  decoys: [
    { spot: "e11", explain: "A device code request from a room screen on the rooms network (10.71.40.22) on Monday afternoon. That is how rooms-display works." },
    { spot: "e14", explain: "h.brennvik's own room-screen sign-in on Monday: she booked Seminar room B2.14 for 13:30, entered the screen's code from her laptop at 13:58, and the token went to the screen at 10.71.40.22. Same flow, all on our network: this is her baseline for the device flow." },
    { spot: "e8", explain: "j.solbakk signing in from his desktop on Monday to approve the mail-cli code his own mutt session on the compute cluster had asked for. Same session as the token collected on the cluster three seconds later: a device flow that stays on our network." },
    { spot: "e9", explain: "j.solbakk verifying the code of his own cluster session on Monday from his desktop, inside the code's lifetime, in the same session as the token the cluster then collected. This is what the device flow looks like when the device is ours." },
    { spot: "e12", explain: "h.brennvik signing in from her laptop on Monday at 13:58 to approve the code shown on the screen in Seminar room B2.14. Same browser session as her morning webmail sign-in; the token went to the screen." },
    { spot: "e13", explain: "h.brennvik verifying the room screen's code on Monday, 35 seconds after the screen asked for it, from her laptop in the same session; the token then went to the screen at 10.71.40.22. Her baseline for the device flow." },
    { spot: "e29", explain: "e.mortensby's webmail session refreshing its token: the webmail app's server-side client (GuzzleHttp, from 10.71.2.15 on our own network) in the session she opened from home at 08:39. A refresh by our own webmail is routine." },
    { spot: "e7", explain: "A mail-cli device code request from the compute cluster login node (10.71.8.10), the use the client was built for." },
    { spot: "e10", explain: "j.solbakk's mutt on the cluster collecting its mail-cli token after he verified the code from his desktop. An offline token for mail-cli is normal when the device is ours." },
    { spot: "e17", explain: "e.mortensby signing in to webmail from home over a Norwegian broadband line with her Mac. A public IP is not a problem in itself; the client, the device and the time are what matter." },
    { spot: "e43", explain: "e.mortensby's webmail reading her mailbox: Roundcube on our webmail server (10.71.2.15) logging in to IMAP for her a second after its token refresh at 10:09:33. Webmail always reaches IMAP from that server." },
    { spot: "s8", explain: "A real meetro meeting link. The meeting exists and waits for a host who never starts it; it only makes the invitation look complete." },
  ],
  clears: [
    { spots: ["h5", "h3"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for larnmoor-congress.co.uk: the message really left the mail system of larnmoor-congress.co.uk, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
    {
      spots: ["e15", "e6", "e54"], reason: "usual_pattern",
      explain: "Her own morning webmail sign-ins on Monday and Tuesday: her laptop 10.71.14.37, Firefox on Linux, office hours. They give the baseline that the 09:47 consent row matches (her browser) and the 09:47:46 token row does not (the VPS).",
    },
    {
      spots: ["e36", "e46", "e47", "e48", "e49", "e52"], reason: "usual_pattern",
      explain: "Her own mail use: webmail (Roundcube on 10.71.2.15) logging in to IMAP for her at 07:58 and 10:20 after its own sign-in and token refresh, and her report to soc@isbrevik.no submitted through webmail at 10:21. Same server, same client: the baseline the logins from 203.0.113.241 do not match. The VPS rows carry the same session id 0754e9bc, because the device page issued the mail-cli offline token inside her live browser session; the client (mail-cli, not webmail) and the address are what differ, and the offline session outlives a sign-out of the webmail session.",
    },
    {
      spots: ["e4"], reason: "known_thread", accept: ["expected_by_user", "consented_sender"],
      explain: "The registration confirmation of 19 November from the same organiser address is genuine and even announces a speakers' check-in in December. That is what made the lure credible, and why the organiser must hear that the mailbox is compromised; if you block anything, block that one sender until they confirm it is clean, never the organiser's domain.",
    },
  ],
  actions: {
    required: [
      { action: "revoke_app_consent", alt: ["revoke_downstream"], targets: ["h.brennvik@isbrevik.no"], wrongTargets: ["j.solbakk@isbrevik.no", "e.mortensby@isbrevik.no"] },
      // Wave O (R9 tier3): layered containment. No password left her, so the reset is accepted, not required.
      { action: "reset_credentials", targets: ["h.brennvik@isbrevik.no"], wrongTargets: ["j.solbakk@isbrevik.no", "e.mortensby@isbrevik.no"], optional: true },
      { action: "block_ip", targets: ["203.0.113.241"], wrongTargets: ["10.71.40.22", "10.71.8.10", "10.71.14.37"] },
      { action: "block_sender", targets: ["a.corrigall@larnmoor-congress.co.uk"], wrongTargets: ["meetro.io", "isbrevik.no", "larnmoor-congress.co.uk"], optional: true },
      "notify_partner",
      "check_clicks",
      "purge_mailboxes",
      "notify_user",
      "restrict_device_code",
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "isolate_host", "genuine_go_ahead"],
  },
  // R7 playtest (tier3): what comes first at expert.
  firstStep: {
    actions: ["revoke_app_consent", "revoke_downstream"],
    explain: "The device code sign-in handed the attacker a live token, and it is still being refreshed. End that token first: revoke the mail-cli consent and its offline token (in Keycloak an offline session outlives a sign-out of the user's normal sessions, so a password reset alone leaves it running). Turning off the device code grant stops the next attempt, not this one.",
  },
  scope: {
    recipients: ["h.brennvik@isbrevik.no", "j.solbakk@isbrevik.no", "e.mortensby@isbrevik.no"],
    accounts: ["h.brennvik@isbrevik.no"],
    hosts: [],
  },
  auth: {
    sendingIp: "203.0.113.236",
    envelopeDomain: "larnmoor-congress.co.uk",
    fromDomain: "larnmoor-congress.co.uk",
    dkimDomain: "larnmoor-congress.co.uk",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "quarantine",
    dmarcResult: "pass",
    explain:
      "Sending IP: our MX hop 'by mx1.isbrevik.no (Postfix)' received it from mail.larnmoor-congress.co.uk [203.0.113.236]. Envelope: Return-Path a.corrigall@larnmoor-congress.co.uk. From: larnmoor-congress.co.uk. " +
      "SPF: v=spf1 ip4:203.0.113.236 -all authorises the IP, and the envelope domain is the From domain, so SPF passes aligned. " +
      "DKIM: d=larnmoor-congress.co.uk s=mail2026, key published at mail2026._domainkey.larnmoor-congress.co.uk, signature verifies, d= is the From domain, so DKIM passes aligned. " +
      "DMARC: p=quarantine at _dmarc.larnmoor-congress.co.uk; both aligned passes give dmarc=pass. Authentication proves the organiser's server sent it; it says nothing about who was typing in the organiser's webmail (Roundcube, submitted over localhost, no client IP in the headers).",
  },
  keyTerms: ["Device code sign-in", "Offline token (Keycloak)"],
  skills: [
    "Device code phishing (OAuth 2.0 device authorization grant)",
    "Reading Keycloak sign-in events",
    "Joining sign-in rows on client, session and code lifetime",
    "Revoking offline tokens and client consent",
    "Reading Dovecot and Postfix logs: what an IMAP token fetched and whether mail was sent as the user",
    "Authentication that passes on a partner's compromised mailbox",
  ],
  reference:
    "Microsoft Threat Intelligence, 'Storm-2372 conducts device code phishing campaign' (13 February 2025, updated 14 February 2025): meeting invitations whose 'meeting ID' is a device code entered on the identity provider's real sign-in page, tokens then used to search and collect mail; " +
    "RFC 8628, OAuth 2.0 Device Authorization Grant (2019), sections 3.2 to 3.5 (device code, user code, verification_uri_complete, polling and expired_token) and 5.4 (remote phishing); " +
    "Keycloak server administration guide, OAuth 2.0 Device Authorization Grant and the event types OAUTH2_DEVICE_AUTH, OAUTH2_DEVICE_VERIFY_USER_CODE and OAUTH2_DEVICE_CODE_TO_TOKEN; " +
    "Dovecot documentation, login_log_format and mail_log_prefix (imap-login Login lines, the Disconnected logout counters), and Postfix SASL_README and smtpd(8) (the smtpd line with client=, sasl_method= and sasl_username= for an authenticated submission).",
};
