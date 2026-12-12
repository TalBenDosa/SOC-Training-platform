# Round 4, designer A: notes for the lead (2026-12-12)

One new case: `supply-agreement-envelope` (expert, email, malicious), pattern (a): the user noticed nothing; the case opens from an identity alert.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Lettermoy Foods | Food manufacturer (dairy desserts and cheese) | Ireland | about 340 staff | Exchange Online (EU region) with Microsoft Entra ID | lettermoy-foods.ie | supply-agreement-envelope |

Banner (new, one per organisation): "EXTERNAL: This email came from outside Lettermoy Foods. Do not click links or open attachments unless you know the sender and expected the message."
Tenant id 077a77ff-e2d7-4627-9258-637e4cbb5038, EURPRD03 (DB1PEPF000509F4 frontend, PA4PR03MB7134 / AS8PR03MB6950 mailbox servers). Time zone Europe/Dublin = UTC in December, so every tool and header reads the same clock.

People (one case only): n.tiernan (Niamh Tiernan, Procurement Manager, the account), c.dunleavy (Conor Dunleavy, Finance, opened the page, sent nothing), r.ruane (Ronan Ruane, unread copy), m.gilsenan (left, copy failed), e.mcgrory (Eimear McGrory, Sales Director, travelling in Milan).

Third parties: Dunvarra Packaging Ltd (dunvarra-packaging.ie, a real supplier in the ERP, impersonated by name only; its own mail is untouched), Inkpath (registry brand, real platform abused through an account the attacker opened; same inkpath.net / mail.inkpath.net DNS blocks and IP 198.51.100.179 as contract-signature-request), Orbimail (free mail behind the Inkpath account, block copied from ceo-quick-task).

Network (allocation A): 192.0.2.26 office egress (AS64700 Callowmore Fibre Ltd, IE; also hosts dunvarra-packaging.ie at 198.51.100.130), 198.51.100.124 relay host = A of inkpathdocs.com, login. and view. (AS64701 Veldwerk Hosting B.V., NL), 192.0.2.37 replay VPS (AS64702 Pellbrook Cloud Ltd, GB), 198.51.100.127 Milan hotel network (AS64703 Navigli Net S.r.l., IT). AS64704 unused.

## Case notes (section 6 style)

**supply-agreement-envelope** (expert, email, malicious). Lure: a genuine Inkpath envelope "Dunvarra Packaging sent you a document to review and sign: Supply Agreement 2027", sent at 08:14 to four Lettermoy addresses from an Inkpath account opened in the supplier's name (account mailbox dunvarra.contracts@orbimail.io, visible only in Reply-To in the headers). The one-page document links to view.inkpathdocs.com (registered 2026-12-06), which redirects to login.inkpathdocs.com, an adversary-in-the-middle relay of the Entra sign-in. The kit cloaks: from the sandbox's hosting egress it redirects to the Inkpath homepage, from a residential exit it shows a CAPTCHA.

Ticket: the ID Protection alert ALR-2026-12-08-0193 ('Unfamiliar sign-in properties', medium, n.tiernan, the 08:40:12 sign-in with its correlation ID), "has not contacted the service desk", and the mail search that returned the envelope. `folder: "Inbox"`, `reportedBy`: "Not reported by the user. Found by mail search for alert ...". No URL, no attacker domain, no outcome words (L4 passes in strict mode).

Authentication row: sending IP 198.51.100.179 (mta-03.mail.inkpath.net), envelope mail.inkpath.net, From inkpath.net, DKIM d=inkpath.net s=ip2026; SPF pass aligned (relaxed), DKIM pass aligned, DMARC p=reject, pass. Authentication passes because the platform is genuine; it cannot say who owns the account.

### The deciding evidence (`decides`: aitm_proxy)

A join of three sources on three values:
- Proxy: n.tiernan's browser (LM-NB-0412, Edge) POSTs the whole Entra sign-in conversation to login.inkpathdocs.com between 08:22:27 and 08:23:02 (GetCredentialType, /common/login, SAS/BeginAuth, SAS/EndAuth, SAS/ProcessAuth, /kmsi), then gets a PDF.
- DNS query: login.inkpathdocs.com A 198.51.100.124.
- Sign-ins: 08:23:00 OfficeHome interactive, MFA completed, client IP 198.51.100.124, her own Edge user agent, device not registered, new session 0ab69198-94a1-4084-b66e-5ed497a117d0.

Shared values: the IP (Entra client IP = A record of the host her browser posted to), the time (ProcessAuth 08:22:59, sign-in 08:23:00) and the user agent.

Why the ticket alone does not decide: an unfamiliar-properties detection is often a new phone, a hotel or a VPN; the alert names a London address and a time, nothing about mail. The rows themselves include a benign foreign sign-in (e.mcgrory, Milan) to show that.
Why the artifact alone does not decide: it is a genuine Inkpath envelope (real look, real links to app.inkpath.net, SPF/DKIM/DMARC pass for inkpath.net) naming a real supplier; the link to the relay is inside the uploaded document, which only the URLs tool and the proxy show.

### Required indicators

| Indicator | Spots | Deciding | Follow-up |
|---|---|---|---|
| aitm_proxy (accept account_misused) | e29 relay sign-in; e12, e14, e15, e16, e17 proxy POSTs | yes | no |
| credentials_submitted (accept form_offsite, credential_request) | e13 POST /common/login, 2317 bytes | no | no (her own POST) |
| new_domain | w3 WHOIS inkpathdocs.com; every proxy row on its hosts (e10 to e18, e22, e23) | no | no |
| account_misused: session replay (accept odd_timing) | e31, e32, e33 sign-ins from 192.0.2.37; e36 ID Protection risk detection | no | yes |
| account_misused: inbox rule | e37 Purview audit New-InboxRule; e6 mail-search row of the real Dunvarra reply moved to RSS Subscriptions | no | yes |

Bonus: lookalike_domain (same spots as new_domain, gate G14), freemail_sender on the Reply-To header h3 (accept reply_to_mismatch), unusual_request on s8 and s10 (records: the Dunvarra contract runs 2025 to 2027, signed on paper, price review by email).

### Follow-ups and the values that carry over

| Time (UTC = Dublin) | Source | Row | User | IP | User agent | Session / id |
|---|---|---|---|---|---|---|
| 08:14:53 | Mail search | e1 delivery | n.tiernan | | | <4jkBbG2FltzPTRk@mta-03.mail.inkpath.net> |
| 08:21:37 to 08:21:38 | Proxy | e8, e9 Inkpath envelope | n.tiernan | 10.20.14.63 (LM-NB-0412) | Edge 159 | envelope c4a81f3e |
| 08:22:09 to 08:23:03 | Proxy | e10 to e18 kit host | n.tiernan | 10.20.14.63 | Edge 159 | POST /common/login 08:22:41 |
| 08:23:00 | Sign-ins | e29 relay sign-in | n.tiernan | 198.51.100.124 (A of login.inkpathdocs.com) | Edge 159 (relayed) | session 0ab69198-... |
| 08:40:12, 08:40:15, 08:58:47 | Sign-ins | e31 to e33 replay (follow-up 1) | n.tiernan | 192.0.2.37 | Linux Chrome 131 | session 0ab69198-...; correlation eda49e16-... |
| 08:40:12 | Records | e36 ID Protection risk detection | n.tiernan | 192.0.2.37 | | correlation eda49e16-... (the alert in the ticket) |
| 08:41:37 | Records | e37 Purview New-InboxRule (follow-up 2) | n.tiernan | 192.0.2.37 | One Outlook Web | AppAccessContext.AADSessionId 0ab69198-... |
| 08:52:06 | Mail search | e6 real Dunvarra reply in RSS Subscriptions, read | n.tiernan | | | rule words: Dunvarra |
| 08:57:02 to 08:57:32 | Proxy | e20 to e23 c.dunleavy loads the kit page | c.dunleavy | 10.20.15.21 (LM-NB-0377) | Chrome 159 | no POST, no relayed sign-in |

Strict order: delivery, click, POST, relayed sign-in, replay, rule, rule fires. Her own session 1a65e751-... (e25, e28, e34: office IP, compliant laptop, desktop Outlook and Teams) runs on beside the stolen one.

### Benign rows next to the follow-ups
- Her own sessions e25, e28, e34 (clear usual_pattern).
- e.mcgrory's Milan sign-in e27 (decoy) with the travel desk booking e41 (clear approved_change).
- n.tiernan's own March inbox rule e38 (decoy: office IP, desktop Outlook, named rule).
- Authentication methods e39 (no method added since 2025-02-18), vendor master e40, c.dunleavy's and r.ruane's sign-ins e26, e30, e35, SharePoint proxy rows e7, e19, e24.
- Other decoys: s9 (Review document button to app.inkpath.net), s4 (external banner), h4 (Inkpath VERP Return-Path, aligned). Clear aligned_auth on h1 and h2.

### Required actions with targets
- reset_credentials: n.tiernan; wrong r.ruane, e.mcgrory. (c.dunleavy is deliberately neither: a reset for him is over-cautious, not wrong; his account stays out of scope.)
- block_ip: 198.51.100.124, 192.0.2.37; wrong 192.0.2.26 (office), 198.51.100.127 (Milan hotel), 198.51.100.179 (Inkpath).
- block_url: inkpathdocs.com; wrong inkpath.net, app.inkpath.net.
- contact_actor_user: n.tiernan.
- purge_mailboxes, check_clicks, report_brand (Inkpath trust team closes the account and the envelope).
- Optional: revoke_downstream (n.tiernan), review_mfa_methods (n.tiernan), block_sender dunvarra.contracts@orbimail.io (wrong: sign@inkpath.net, inkpath.net, orbimail.io, dunvarra-packaging.ie, orders@dunvarra-packaging.ie), warn_impersonated.
- Wrong: release_message, mark_spam, isolate_host.

### Scope
- recipients: n.tiernan, c.dunleavy, r.ruane (m.gilsenan's copy failed, 550 5.1.10).
- accounts: n.tiernan only (c.dunleavy loaded the page but sent nothing and has no relayed sign-in; e.mcgrory and r.ruane did nothing).
- hosts: none (no payload; LM-NB-0412 and LM-NB-0377 are candidates from the proxy and stay out).

### Domains checked
`research/phishing/domain-checks-r4a.json`: lettermoy-foods.ie (org), inkpathdocs.com (attacker), dunvarra-packaging.ie (third party), veldwerkhost.net (provider name servers), plus alternatives not used (lettermoy.ie, lettermoyfoods.ie, dunvarra.ie, brackwater-packaging.ie, brackwaterpackaging.ie). All unregistered and undelegated on 2026-12-12; names searched as exact strings. Brand and service domains reused as they are: inkpath.net, orbimail.io (registry records from 2026-12-09).
Not registry-checked because they are Microsoft namespaces shown as data only: lettermoyfoods.sharepoint.com (proxy rows), lettermoyfoods.onmicrosoft.com (sign-in log source line). Provider names searched: Callowmore Fibre, Veldwerk Hosting, Pellbrook Cloud, Navigli Net (no company of those names).

### Reference
Microsoft Threat Intelligence, "Detecting and mitigating a multi-stage AiTM phishing and BEC campaign" (8 June 2023); Microsoft Threat Intelligence, "From cookie theft to BEC: Attackers use AiTM phishing sites as entry point to further financial fraud" (12 July 2022); Microsoft Entra ID Protection risk detection types and the sign-in log Session ID; Wallarm via SecurityWeek, "DocuSign APIs abused to deliver fake invoices" (November 2024) and DocuSign's 2021 notice of malicious URLs inside legitimate envelopes; Proofpoint, e-signature phishing with AitM.

## Open for the lead
1. No action "remove the inbox rule / mailbox forwarding". The key explains it in the summary and the rule follow-up; the closest graded actions are reset_credentials (with session revoke) and contact_actor_user. A `remove_mailbox_rules` action (targets: account) would fit this case, D's cases and any BEC follow-up.
2. hold_payment is neither required nor wrong: no payment or vendor change exists yet, but the rule is clearly preparing invoice fraud, so a learner who freezes Dunvarra payments is being careful, not wrong.
3. notify_partner is left out: Dunvarra is impersonated, not compromised (warn_impersonated is optional). If the lead wants it graded, it belongs in neither list.
4. The ID Protection record (e36) is counted in the replay follow-up: flagging the alert row itself as account_misused is reasonable. If the grader's follow-up scoring should take only sign-in rows, drop e36 from that indicator (it then becomes a benign row).
5. The sandbox note of the Inkpath view page describes the uploaded document and quotes its link in the PDF request note, so the kit URL is findable from the URLs tool once the envelope link is run, and from the proxy.
6. Inkpath is now used both as a genuine envelope (contract-signature-request) and as an abused platform here, with identical DNS, DKIM key, sending IP and mail look. Good pair for the debrief; the brand look must stay frozen.
