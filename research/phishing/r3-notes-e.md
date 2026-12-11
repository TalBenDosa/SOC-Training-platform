# Round 3 notes, designer E

- stopped on sso-session-page

The sso-session-page case and key files are exactly as they were before round 3 (git shows no change). Its gate failures L1 and L5 are still open. pakkasranta-id.com was checked before the stop and is recorded in domain-checks-r3e.json, but no case uses it.

## shared-file-viewer (web, advanced, malicious, Fondation Aubrelle, France, Exchange Online EU with Okta)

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

## delivery-update-thread (SMS, expert, malicious, Sotlavia Lab Supply, Slovenia)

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

## Domains checked (domain-checks-r3e.json)
torvanel-ceramics.com, serrabel-dns.net, seewlen-hosting.ch, alpstein-vv.ch (re-check), pakkasranta-id.com (stopped case, unused) and velmora-ceramics.com (unused: other businesses use the name Velmora). All are unregistered and undelegated. torvanel.com is registered by someone else and is not used.

## Open for the lead
- The sso-session-page rework is stopped. The case is unchanged and still fails L1 and L5.
- The OUTCOME_WORDS regex catches the brand name "Veltra Post" (see above).
- The DNS tool answers CNAME only for DKIM selectors, so a case cannot show "no CNAME to our identity provider tenant" for a host name except through a record. I found this while planning the stopped case.
