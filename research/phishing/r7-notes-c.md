# Round 7, designer C: payroll-register-message (2026-12-13)

Case: `payroll-register-message` (email, advanced, legitimate). Lure new to the set: a genuine encrypted secure message whose content sits in an HTML envelope attachment that posts to the encryption service's own host. The surface is the HTML-attachment credential lure point for point; the Attachment tool, Domain lookup, the worksheet, the earlier messages and the processor records decide.

Files: `src/lib/phishing/cases/payroll-register-message.ts`, `src/lib/phishing/keys/payroll-register-message.ts`, one import and one array entry in each `index.ts`, `research/phishing/domain-checks-r7c.json`. types.ts, brands.ts, UI and gate scripts unchanged.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Kranoria Dairy | Dairy producer (feta, yoghurt and milk, one plant and a cheese store) | Greece | about 380 staff | Exchange Online (EU region) | kranoria.gr | payroll-register-message |

External banner (house style, names the organisation): "EXTERNAL: This email came from outside Kranoria Dairy. Do not open links or attachments unless you know the sender and expected the message."

Tenant GUID 2caff5bf-7bfb-4964-af6e-05e6d04fafee (X-MS-Exchange-CrossTenant-Id, X-EOPTenantAttributedMessage). Exchange hosts (EURPRD04, grep: not used in any other case): EOP AMS0EPF000001B4 (mxHop AMS0EPF000001B4.mail.protection.outlook.com, 10.167.16.211), frontends VI1P190CA0027 / 0013 / 0051 (EURP190), mailbox servers VI1PR04MB6283, VI1PR04MB5926, AS8PR04MB7719. Network-Message-Id bf368e59-045a-4edc-ab50-08df54fb14a8 (tick group 08df54fb14a8 = 2026-12-08 07:15:47 UTC, the EOP hop; G30). Head office place: Larissa area (not printed). People (initial plus surname): f.karavela (Fotini Karavela, Payroll Officer since 2026-11-02, reporter, laptop KRD-NB-0231, 10.31.6.44), s.lianidis (Stavros Lianidis, HR Manager, earlier recipient). No phone numbers printed (Greece has no published fiction range; the HR work note says "the number in the agreement").

Partner (fictional, data only): **Misthoria Payroll Services I.K.E.**, Athens, the dairy's payroll processor since 2024 (payroll services agreement no. 2024/02, DPA no. 2024/03). Domain misthoria.gr (registered 2016, mail on Exchange Online, SPF `include:spf.protection.outlook.com include:_spf.cloisend.net -all`, DMARC p=quarantine, DKIM selector csm1 = CNAME to csm1.misthoria-gr._domainkey.cloisend.net). Sender: Eleni Papadrosou, Payroll Accountant.

Encryption service (fictional third party, data only, not in brands.ts, like Dunwray Voice): **Cloisend Secure Mail**, Cloisend B.V., Utrecht. cloisend.com (corporate and help, 2011), cloisend.net (service infrastructure, 2013): relays mta1/mta2.cloisend.net, internal envelope hosts env-p3-NN.int.cloisend.net, envelope and key host open.cloisend.net (OV certificate O=Cloisend B.V.), bounces bounce+<envelope>@cloisend.net, one-time codes from no-reply@cloisend.net. Message-ID `<csm3.<UTC yyyymmddhhmmss>.<envelope id lower case>@env.cloisend.net>`, X-Mailer "Cloisend Envelope Service 3.4" (3.3 in October), header X-Cloisend-Envelope, attachment `CSM_Envelope_<UTC date>T<time>.html`, envelope ids `CSM-XXXX-XXXX-XXXX`, opening window 30 days. Notification template: partner-branded logo block "<Sender org> | Secure message", table From / Subject / Sent / Opens until, steel blue #2f4b6e header bar, footer "Sent by <org> with Cloisend Secure Mail. Cloisend B.V., Utrecht, the Netherlands." Postfix long queue ids from scripts/phish-qid.ts.

## Network allocation used (block C of round 7)

| IP | ASN | Role |
|---|---|---|
| 198.51.100.71 | AS64780 Cloisend B.V., NL | mta1.cloisend.net (October register) |
| 198.51.100.72 | AS64780 | mta2.cloisend.net (this message and November); `_spf.cloisend.net` = ip4:198.51.100.71 ip4:198.51.100.72 |
| 198.51.100.73 | AS64780 | cloisend.com / www |
| 198.51.100.74 | AS64780 | open.cloisend.net (rDNS open-lb2.cloisend.net) |
| 192.0.2.146 | AS64781 Draxenet Telecom S.A., GR | misthoria.gr web host (rDNS web146.hosting.draxenet.gr) |

Unused: 192.0.2.142-145 and .147-149, 198.51.100.75-79, all of 203.0.113.110-116, AS64782-AS64783. Real Microsoft infrastructure only as other cases show it (EOP internal 10.167.x hop, mail.protection.outlook.com MX).

## Authentication row (CASE-DESIGN section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| payroll-register-message | 198.51.100.72 | cloisend.net | misthoria.gr | misthoria.gr | pass (unaligned, include:_spf.cloisend.net) | pass (s=csm1, CNAME to the service's key) | DKIM only | quarantine | pass (on DKIM) |

Decision on the route: the service sends on behalf of the partner. The Return-Path is the service's bounce domain (SPF passes for cloisend.net, not aligned), and the service signs as the partner with a key the partner delegated by CNAME, so DMARC passes on aligned DKIM. This is the second "SPF does not count, DKIM carries DMARC" case after fintech-forum-programme, with a different cause (a third-party sender, not a missing include), and the Return-Path mismatch becomes a decoy.

## Case note (section 6 style)

**payroll-register-message** (email, advanced, Kranoria Dairy, Greece, legitimate): the dairy's payroll processor, Misthoria Payroll Services, sends the monthly payroll register by Cloisend Secure Mail, as the DPA requires. From December the recipient changed from the HR manager to the new payroll officer (REQ-2026-0412, confirmed by phone with the processor on 26 November). At 09:15 on Tuesday she gets her first one: no text from the sender, a notification and an .html envelope. She opens it, asks for a one-time code, types it, the register opens and she downloads it; then she reports it because "the page was not on Misthoria's website" and asks whether typing the code was safe. Decoys on the artifact: the HTML attachment a1, "save it and open it in your browser" s11, the one-time code line s12; on the tools: the Return-Path h4 on the service's domain, her 201 KB POST e8 to open.cloisend.net. Clears: content_clean on a1 (static analysis and sandbox), aligned_auth on the stamp and DKIM d=misthoria.gr, brand_owned_domain on the WHOIS of cloisend.net and cloisend.com, real_infrastructure on the WHOIS and DNS of misthoria.gr (SPF include and DKIM CNAME into cloisend.net), known_thread on the October and November registers and the matching header lines, expected_by_user on the processor register and the HR request, real_infrastructure on her proxy rows and the code mail. Actions: notify_user (verify_out_of_band optional). Wrong: block_sender, block_url, block_ip, block_hash, purge_mailboxes, reset_credentials, report_brand, isolate_host, mark_spam. release_message is neither required nor wrong: the message was delivered to the Inbox, never held. Scope empty; f.karavela optional as recipient.

## Deciding evidence (why the ticket and the artifact alone do not decide)

The artifact has the full shape of the HTML-attachment lure (an envelope file to open in the browser, a code prompt, a form to a domain other than the sender's, the user's address pre-filled inside the file, no personal text), and the ticket repeats the user's doubt. It vouches for nothing. What decides it, at least two tools:
- Attachment tool (a1): encrypted payload (187,904 base64 characters, entropy 7.99 bits per byte, header CSM3); both forms POST only to open.cloisend.net; one six-digit code field, password fields 0; inline script 2.3 KB, readable, eval/Function/atob/document.write/location 0; external resources only from open.cloisend.net with integrity attributes; hash unknown to all engines (each envelope is unique). Sandbox: loaded the two resources, contacted open.cloisend.net only, wrote nothing outside the browser cache, no child processes, stopped at the code prompt.
- Domain lookup w2 (cloisend.net, 2013), w5 (cloisend.com, 2011): registrant Cloisend B.V., same registrar and name servers; OV certificate of open.cloisend.net O=Cloisend B.V., Utrecht. w1 (misthoria.gr, 2016): SPF include:_spf.cloisend.net and DKIM selector csm1 as a CNAME into cloisend.net.
- Worksheet and headers h1, h2: SPF pass unaligned, DKIM d=misthoria.gr pass aligned, DMARC pass under p=quarantine.
- Mail search e3, e4 (m1, m2): the October and November registers to s.lianidis in the same form (relays mta1/mta2, env-p3 hosts, Message-ID form, X-Mailer, selector csm1, attachment naming). e2: the code mail from no-reply@cloisend.net two seconds after her code request.
- Records e11 (processor register: DPA Annex 2 names Cloisend Secure Mail and open.cloisend.net as the channel, the sender as contact, her as recipient from 1 December) and e12 (REQ-2026-0412, the change and the one-time code note).
- Proxy e5 to e10: only open.cloisend.net (resources, code request, open, file download), then www.misthoria.gr.

No sign-in log and no EDR view: nothing in the story touches her account or her endpoint beyond the browser, and the brief offers neither.

## Design decisions

- Advanced, not expert: the ticket and the records are generous enough (the HR work note says the first envelope opens with a one-time code), and the attachment analysis alone is close to decisive; the difficulty is reading the static analysis and the unaligned SPF correctly, not correlating hidden rows.
- The envelope posts the encrypted payload back to the service with the code (the "open online" model) rather than decrypting in the browser. Both exist in real products (the Cisco Recipient Guide describes decryption software in the file that needs an Internet connection and an "Open Online" alternative; Proofpoint's SecureMessageAtt.html sends the recipient to the service to read the message). Posting the payload gives the analyst a large, alarming POST to explain (decoy e8), which is the realistic thing a careless analyst calls exfiltration.
- One-time code by email instead of a service account password: no password of any kind is typed, which keeps the reset_credentials trap honest, and the code mail (e2) is a row the analyst can tie to her code request.
- Record ids: the agreements are written "no. 2024/02" and "no. 2024/03" and the HR request "REQ-2026-0412", because ids like PSA-2024-02 and HR-REQ-2026 were offered as host names by the scope list (collect.ts HOST_RE).
- The bureau's website visit (e10, 09:44) matches her note that the page was not on Misthoria's site, and shows the proxy window after the open holds nothing unexpected.

## References

- Cisco Registered Envelope Service 5.3 Recipient Guide (20 May 2017), chapter 1: the attachment "uses the naming convention of securedoc_dateTtime.html", "contains both the Registered Envelope and the encrypted content", "a computer must have an Internet connection to properly display the Registered Envelope and decrypt the message"; SAML single sign-on option; troubleshooting "Open Online" and forwarding: https://res.cisco.com/websafe/docs/Cisco_Registered_Envelope_Recipient_Guide.pdf
- Cisco, "Troubleshoot failed to open encrypted email" (document 218005): gateways that rewrite URLs inside securedoc.html break the envelope: https://www.cisco.com/c/en/us/support/docs/security/email-encryption/218005-troubleshoot-failed-to-open-encrypted-em.html
- University of Minnesota IT, "Proofpoint: Receive and Decrypt Secure Messages" (SecureMessageAtt.html opens in a browser, register or sign in): https://it.umn.edu/services-technologies/how-tos/proofpoint-receive-decrypt-secure
- Cofense, Clint Ilagan, "Phishing in Disguise: How Email Security Brand Spoofing Erodes Trust" (18 December 2024): HTML attachment in a secure email vendor's look asks for credentials and sends them to the attacker's server: https://cofense.com/blog/phishing-in-disguise-how-email-security-brand-spoofing-erodes-trust ; coverage: https://siliconangle.com/2024/12/18/cofense-report-warns-credential-harvesting-attacks-spoof-proofpoint-mimecast-virtru/
- Trustwave SpiderLabs, Rodel Mendrez, "HTML File Attachments: Still A Threat" (6 October 2022): hard-coded victim address, obfuscated script, exfiltration script on the actor's server: https://levelblue.com/blogs/spiderlabs-blog/html-file-attachments-still-a-threat
- KnowBe4 blog, "Phishing Campaign Impersonates Zix Messages" (1 October 2021, Armorblox research): https://blog.knowbe4.com/phishing-campaign-impersonates-zix-messages
- PCrisk, "You Have Received A Secure Message" email scam (securedoc.html, SecureDoc_EFT_Payment_Completed.html opening a sign-in page): https://www.pcrisk.com/removal-guides/27434-you-have-received-a-secure-message-email-scam (secondary, not cited in the key)

The key's reference names Cisco, Proofpoint, Cofense, Trustwave SpiderLabs, Armorblox, KnowBe4 and Zix in neutral teaching text only; nothing on the artifact.

## Domain and name checks (research/phishing/domain-checks-r7c.json, 2026-12-13)

Unregistered: cloisend.com and cloisend.net (rdap.verisign.com 404 with control google.com 200; Verisign port-43 WHOIS "No match" with control found; NXDOMAIN on Google and Cloudflare DNS over HTTPS); kranoria.com and misthoria.com (alternatives, not used; RDAP 404, NXDOMAIN). The .gr registry has no RDAP and no automated WHOIS, so kranoria.gr, misthoria.gr and draxenet.gr were checked by delegation (NXDOMAIN on both resolvers, control google.gr answered) and exact-string web search. Web searches: "Cloisend" (none; nearest cloisonne), "Misthoria" payroll (none; nearest unrelated the Greek payroll product KatharosMisthos, misthos being the Greek word for wage), "Kranoria" (none; nearest the village Kranochori), "Draxenet" (none). Rejected before use: sealvane.com (registered and delegated by someone else), so the service is Cloisend, not Sealvane. People's surnames Papadrosou, Karavela, Lianidis: no notable person found.

## Gate output for this case

`npx tsx scripts/validate-phishing.ts` and `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts`: no line for payroll-register-message; both PASS for the whole set (42 cases, only the known sso-session-page warning). `npx tsc --noEmit` clean. `npx vitest run src/lib/phishing src/app/api/phishing`: 211 of 211 passed. Grading check with scripts/phish-playgrade.ts on two made-up submissions: a careful legitimate submission scores 100; a careless "malicious" submission (flags on the attachment, the POST, the Return-Path and the code line; block, reset, purge) scores 15.

## Open for the lead

- CASE-DESIGN section 3 could gain decoy rows: "An HTML envelope attachment of an encryption service (forms post only to the service's long-registered host, no password field, readable script)", "A large POST of the encrypted payload to the service when the envelope is opened", "Return-Path on the sending service's bounce domain with aligned DKIM delegated by CNAME". Section 4 could gain the theme "Encrypted secure message with an HTML envelope (genuine)", references as above.
- The partner's website host is on a fictional Greek provider, Draxenet Telecom S.A. (AS64781), new to the set. If you prefer reusing an existing provider, any EU hosting ASN works; nothing else depends on it.
- Registrars named as data: Papaki Ltd. (a real accredited .gr registrar) for both .gr domains, Realtime Register B.V. (a real Dutch registrar) for the service. Same class as MarkMonitor and Safenames elsewhere; change if you want one registrar name across the set.
- release_message is left out of both lists because the message reached the Inbox. If the lead wants the lesson "release only what was held" spelled out, it could be added as wrong.
- A twin is possible at expert later: the same envelope look from a compromised partner mailbox whose form posts to a fresh host.
- No safety filter blocked anything in this run; nothing was dropped.
- While running my first play pack I passed the case id as the output directory by mistake, so `scripts/phish-playpack.ts` wrote a folder `payroll-register-message/` into the repo root. I moved it out to my scratchpad; the checkout holds no extra folder from me.
