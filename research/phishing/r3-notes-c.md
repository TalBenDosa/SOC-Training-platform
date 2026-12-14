# Round 3, designer C: notes for the lead (2026-12-11)

Three reworked cases, no new case, no new domain, no new IP or ASN. No `domain-checks-r3c.json`: every registrable domain in the three cases was already in the registry (the subdomain `mail.workvine.io` added below falls under `workvine.io`). Gate (strict), tsc, vitest and eslint are clean for all three.

## Organisation rows (unchanged)

| Case | Organisation | Sector | Country | Platform | Domain |
|---|---|---|---|---|---|
| contest-vote-text | Hollinbrook Learning Trust | School trust | United Kingdom | Google Workspace | hollinbrook-trust.org.uk |
| network-message-page | Fjordrekrutt | Recruitment agency | Norway | Google Workspace | fjordrekrutt.no |
| recruiter-message-link | Kelvara Trading | Commodity trading house | Singapore | Exchange Online (APAC) | kelvara.sg |

## contest-vote-text (intermediate, SMS, malicious)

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

## network-message-page (advanced -> intermediate, web, malicious)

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

## recruiter-message-link (expert, web, malicious)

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

## References (unchanged in substance)
- contest-vote-text: "vote for my niece" messaging-app takeovers (UK Action Fraud 2023, Israel National Cyber Directorate 2024).
- network-message-page: phishing pages on trusted hosting services (Netskope Threat Labs 2024 and 2025, CISA).
- recruiter-message-link: fake recruiter personas in professional networks (ESET and ClearSky, Operation Dream Job; FBI IC3 PSAs); kit cloaking (Microsoft Threat Intelligence, Proofpoint 2024 and 2025).

## Stopped on
None.
