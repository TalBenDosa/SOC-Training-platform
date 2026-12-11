# Round 3, designer B: notes for the lead

Branch `feat/phishing-investigation`, local only, nothing committed. Gate (strict), tsc, vitest and eslint clean for these three cases on 2026-12-11.

Cases: `wallet-activity-review` (reworked), `business-wallet-review` (new, its legitimate twin), `membership-renewal-hold` (reworked). All intermediate, email, plain action ids, no targets, no scope.

## Organisation rows (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Rathmoy Ceramics | Ceramics studio and online shop | Ireland | about 30 staff | Exchange Online (EU region) | rathmoy-ceramics.ie | business-wallet-review |

Banner (one per organisation): "[External] This email came from outside Rathmoy Ceramics. Take care with links and attachments from senders you do not know."
Tenant GUID 42cc8d10-3b48-4fc5-8fbb-724c47a2b6a5, eurprd03 hosts. Reporter o.keaveny (Orla Keaveny), new person.
Paekivi Studio and Tollmere Shipping are unchanged.

## Case notes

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

## Authentication rows (CASE-DESIGN section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC |
|---|---|---|---|---|---|---|---|
| wallet-activity-review | 198.51.100.205 (Sendrift) | bounce.paylio-alerts.com | paylio-alerts.com | paylio-alerts.com | pass, aligned | pass, aligned | p=none, pass |
| business-wallet-review | 192.0.2.141 (mta-21.em.paylio.money) | em.paylio-notices.com | paylio-notices.com | paylio-notices.com | pass, aligned | pass, aligned | p=reject, pass |
| membership-renewal-hold | 203.0.113.94 (unchanged) | trivanto-mail.com | cartwell.co.uk | none | pass, not aligned | none | p=quarantine, fail |

## Brand look and registry (CASE-DESIGN section 7)
- Paylio: add paylio-notices.com (go., em.) as a genuine Paylio domain (registered 2026-11-17, MarkMonitor, ns1 to ns3.paylio.money, DigiCert OV, selector pn2026, A 192.0.2.215 in AS64626). Sending stays on em.paylio.money (192.0.2.136/29).
- Postwyn (email marketing service, e.postwyn.net click tracker, AS64657, 203.0.113.177) is a one-off fictional organisation like Sendrift, not a registry brand: it never appears as branding on an artifact, only as a link host.
- Tarnwick Hosting Ltd. (shared web host, GB, AS64656, 203.0.113.176, ns1/ns2.tarnwick-dns.net) hosts the compromised brackwater-campsite.com.

## Allocations used
IPs 192.0.2.215 (Paylio, AS64626, LU), 203.0.113.176 (Tarnwick, AS64656, GB), 203.0.113.177 (Postwyn, AS64657, NL). 203.0.113.178/31 appears only inside Postwyn's SPF text. Reused: 192.0.2.141 (Paylio mta-21, as in wallet-sign-in-notice), 198.51.100.205, 203.0.113.97, 203.0.113.94, 192.0.2.166 (unchanged cases' own).

## Domains checked
`research/phishing/domain-checks-r3b.json`: paylio-alerts.com (attacker), paylio-notices.com (brand), brackwater-campsite.com, tarnwick-dns.net, postwyn.net (third-party), rathmoy-ceramics.ie (org); also checked and not used: rathmoy.ie, torvanne-ceramics.ie, torvanne.ie (too close to the brand Orvane Bank), sendalto.net, paylio-business.com. All unregistered and undelegated on 2026-12-11 (RDAP, registry WHOIS on port 43 for .com/.net/.ie, NS through 8.8.8.8 and 1.1.1.1, exact-string web search). paylio-resolution.com is no longer used by any case.

## References
- wallet-activity-review: APWG Phishing Activity Trends Reports 2025 (payment services among the most targeted sectors); Kintis et al., "Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse", ACM CCS 2017.
- business-wallet-review: M3AAWG Sender Best Common Practices (separate mail streams); RDAP, RFC 9083.
- membership-renewal-hold: Trustwave SpiderLabs (now LevelBlue), "Trusted Domain, Hidden Danger: Deceptive URL Redirections in Email Phishing Attacks", 29 January 2024 (marketing click-tracking domains abused as redirects); Microsoft Threat Intelligence, "Widespread credential phishing campaign abuses open redirector links", 26 August 2021; Microsoft Defender for Office 365 guidance on spoof intelligence and quarantine release.

## Open for the lead
1. Gate G4 against the one-block rule: a brand domain that carries a DKIM key cannot appear in two cases. The second case's identical `p=` is reported as a run shared with the first case (the owner string includes the case id), while the WHOIS/DNS block rule demands the identical record. I worked around it: wallet-activity-review and business-wallet-review use the `www.paylio.money` block (no DKIM key) for the ownership comparison; `paylio.money` with selector pl2026 stays in wallet-sign-in-notice only. Suggest exempting an identical domain + selector + key across cases in G4.
2. CASE-DESIGN section 7 (Paylio row) and section 6 tables need the rows above; the intermediate count gains one legitimate case.
3. The twin pair shares nothing that a learner could memorise: different organisation, country and mail platform; same brand look. If the lead wants the pair served next to each other, that is an ordering decision (order.ts), not touched here.
4. Nothing stopped by the safety filter.
