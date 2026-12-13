# Round 6, designer A: notes for the lead (2026-12-13)

Case: `voice-message-link` (email, expert, legitimate). The twin of `voicemail-notification`: the same surface (an organisation-branded voicemail notice from a sender domain the analyst has never seen, no audio attached, one Play button), and this time it is the real notice. Only tools decide.

Files: `src/lib/phishing/cases/voice-message-link.ts`, `src/lib/phishing/keys/voice-message-link.ts`, one import and one array entry in each `index.ts`, `research/phishing/domain-checks-r6a.json`. types.ts and brands.ts unchanged.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Brackwater Homes | Housing association (social landlord, about 7,000 homes) | United Kingdom | about 520 staff | Exchange Online (UK region) with Microsoft Entra ID single sign-on; hosted telephony from Dunwray Voice | brackwater-homes.org.uk | voice-message-link |

External banner (house style, names the organisation): "External email: this message came from outside Brackwater Homes. Be careful with links and attachments, even from senders you recognise."

Tenant GUID 4b79d7b3-8d0c-4d26-bdd6-b81ae3f5a836 (X-MS-Exchange-CrossTenant-Id, X-EOPTenantAttributedMessage, and the tenant in the SAML redirect URL). Exchange hosts GBRP265: EOP LO3PEPF00002E1B, frontends LO2P265CA0218 / 0144 / 0061 / 0077, mailbox servers CWLP265MB6274, CWLP265MB5517, LO0P265MB3871, LO0P265MB2208 (grep: not used in any other case). Head office place: Halifax (West Yorkshire). People (initial plus surname in addresses): r.ashgrove (Rosalind Ashgrove, Income Officer, ext. 2217, reporter), e.tolliver (Ewan Tolliver, ICT Infrastructure, telephony administrator), j.thornbury, s.blackwood, the shared repairs@ mailbox. Phone numbers: Ofcom drama ranges only (+44 113 496 0xxx Leeds, +44 7700 900xxx).

Third party (not a consumer brand, not in brands.ts, data only): **Dunwray Voice**, the hosted telephony service of Dunwray Communications Ltd, Manchester. Domains dunwray.co.uk (corporate, portal, first notification platform, registered 2009) and dunwray-alerts.com (second notification platform, registered 2026-11-12). Its notification template: organisation-branded logo block ("<Org> | Voicemail"), table From / Received / Length / Mailbox, teal #1f5f7a header bar and rect button, footer "<Org> | Voicemail provided by Dunwray Voice". Platform 1 (until 2026-12-07 18:00): voicemail@dunwray.co.uk, X-Mailer "Dunwray Voice Notify 4.8", Message-ID `<vm.<UTC time>.<mailbox>.<msg id>@dunwray.co.uk>`, subject "Voice message from ...", WAV attached, Play link straight to portal.dunwray.co.uk/vm/play/<id>, internal host notify-p1-02. Platform 2: voicemail@dunwray-alerts.com, X-Mailer "Dunwray Notify 5.1", Message-ID `<vm2.<UTC time>.<mailbox>.<msg id>@notify.dunwray-alerts.com>`, subject "Voicemail from ...", Play link through link.dunwray-alerts.com/c/<token>?m=<id>, internal host notify-p2-04. Both relay through mta2.dunwray.co.uk (198.51.100.51); the provider's customer communications go through mta1 (198.51.100.50). Postfix long queue ids generated with scripts/phish-qid.ts.

## Network allocation used (block A of round 6)

| IP | ASN | Role |
|---|---|---|
| 198.51.100.50 | AS64750 Dunwray Communications Ltd, GB | mta1.dunwray.co.uk (provider notices to administrators, m3) |
| 198.51.100.51 | AS64750 | mta2.dunwray.co.uk (every voicemail notice, old and new platform); in `_spf.dunwray.co.uk` = ip4:198.51.100.50/31 |
| 198.51.100.52 | AS64750 | dunwray.co.uk / www |
| 198.51.100.53 | AS64750 | portal.dunwray.co.uk (rDNS portal-lb1.dunwray.co.uk) |
| 198.51.100.54 | AS64750 | link.dunwray-alerts.com (rDNS link-lb1.dunwray.co.uk) |
| 192.0.2.41 | AS64751 Calvarth Fibre Ltd, GB | Brackwater Homes office egress (rDNS gw1.brackwater-homes.org.uk) |

Unused from the block: 198.51.100.55-56, 192.0.2.40 and .42-.49, all of 203.0.113.30-39, AS64752-AS64754. Real Microsoft infrastructure appears only as other cases show it (EOP internal 10.167.x hop, login.microsoftonline.com and teams.microsoft.com in proxy rows, recorded as real-service).

## Authentication row (CASE-DESIGN section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| voice-message-link | 198.51.100.51 | dunwray-alerts.com | dunwray-alerts.com | dunwray-alerts.com | pass (include:_spf.dunwray.co.uk) | pass (s=dn2611) | both yes | reject | pass |

## Case note (section 6 style)

**voice-message-link** (email, expert, Brackwater Homes, United Kingdom, legitimate): the housing association's hosted telephony provider moved the tenant to its second notification platform on Monday 7 December at 18:00 (new sender domain dunwray-alerts.com, registered by the provider on 12 November, Play links through a click tracker), and at 18:12 the association's own telephony administrator set delivery to "Email with link only" after a data protection review (tenants' voicemails were being copied into mailboxes as WAV files). On Tuesday at 09:12 the income officer gets her first notice from the new sender: no recording, one Play button, "this link works for 14 days". She presses Play, the portal asks her to continue with her work account, she does, then she reports it because it "felt like the training examples" and asks whether to change her password. Decoys on the artifact: the sender domain (provider name plus a word, four weeks old), the missing attachment, the tracked Play button, the expiry line; on the tools: the "Newly registered" engine and NRD category on the WHOIS block, the tracker's 302 in the proxy, her 12 KB POST to the portal (the SAML response). Clears: our stamp and the aligned DKIM; the WHOIS of both provider domains (same registrant, registrar, name servers; the OV certificate names the provider); the same relay and Message-ID form as her earlier notices from voicemail@dunwray.co.uk; the provider's announcement to the administrator, CHG0007731 and the provider's settings audit; and the decisive correlation: the SAML redirect goes to our own Entra tenant (same GUID as X-MS-Exchange-CrossTenant-Id), Entra logged one interactive sign-in to the enterprise app "Dunwray Voice Portal" from her office IP, her Edge, her compliant laptop and her morning session (token from the PRT, no password), then the audio GET; the provider's voicemail log holds this exact call and records it played by her SSO account. Actions: notify_user (verify_out_of_band optional). Wrong: block_sender, block_url, block_ip, purge_mailboxes, reset_credentials, revoke_downstream, isolate_host, report_brand, mark_spam. Scope empty; r.ashgrove optional as recipient. No release_message: the message was never held.

## Deciding evidence (why the ticket and the artifact alone do not decide)

The artifact has every tell testers used to decide `voicemail-notification` (a known display name over an unseen domain, no audio, one Play button) plus an expiry line and a combo-squat-shaped domain; the ticket repeats the user's doubts and asks about her password, and vouches for nothing. What decides it:
- Domain lookup w1 (dunwray-alerts.com) and w2 (dunwray.co.uk): registrant Dunwray Communications Ltd on both, MarkMonitor, NS ns1/ns2.dunwray.co.uk; OV certificate O=Dunwray Communications Ltd; SPF include:_spf.dunwray.co.uk; DMARC rua to dunwray.co.uk.
- Headers h1, h2, h3, h10: stamp spf/dkim/dmarc pass for dunwray-alerts.com; relay mta2.dunwray.co.uk (198.51.100.51) after the provider's internal notify-p2-04; compare e5/e6 (m1, m2): the same relay from notify-p1-02.
- Mail search e7 (m3): the provider's 18 November announcement to the telephony administrator naming the new sender, the tracker host and the link-only option. Records e23 (CHG0007731), e24 (settings audit 18:00:03 platform move, 18:12:41 link only by e.tolliver), e25 (voicemail log: this call, message 7f3a91c2, played by her SSO account).
- Proxy e8 to e15 and Entra e21, e26, header h11: tracker, portal, SAML redirect to tenant 4b79d7b3-... (equals X-MS-Exchange-CrossTenant-Id), POST of the SAML response to the reply URL registered in the enterprise application, audio GET 304,640 bytes; one interactive Entra sign-in to Dunwray Voice Portal at 09:31:51 from 192.0.2.41 in her own session, device BWH-LT-0217 compliant, incoming token primaryRefreshToken. Baseline e17 to e20, e22, including her sign-in to the same app on 24 November when she played the 24 November notice.

No EDR view: the brief asked for none and nothing on the endpoint is part of the story.

## References

- RingCentral support, "Managing messaging notifications in the Admin Portal" (article 9740): the "Include attachment with email" option for voicemail notifications, https://support.ringcentral.com/s/article/9740
- Webex help, "Configure organizational settings for voicemail" (hc69wk): administrators control whether voicemail is copied to email, https://help.webex.com/hc69wk ; user side: https://help.webex.com/en-us/article/fdkhld/Configure-your-voicemail-settings
- Zoom community answers on the company-level choice of audio file or transcription in voicemail emails, https://community.zoom.com/t5/Zoom-Phone-System/voicemail-email-delivery/m-p/7113 (community source, not used in the key)
- Zscaler ThreatLabz, "Resurgence of Voicemail-themed Phishing Attacks Targeting Key Industry Verticals in the US" (June 2022), https://www.zscaler.com/blogs/security-research/resurgence-voicemail-themed-phishing-attacks-targeting-key-industry ; coverage: https://www.theregister.com/2022/06/21/phishing-voicemail-microsoft-zscaler/
- Zscaler ThreatLabz, "New Voicemail-Themed Phishing Attacks Use Evasion Techniques and Steal Credentials" (July 2020), https://www.zscaler.com/blogs/security-research/new-voicemail-themed-phishing-attacks-use-evasion-techniques-and-steal-credentials

The key's reference names RingCentral, Webex Calling and Zscaler ThreatLabz in neutral teaching text only; nothing on the artifact.

## Domain and name checks (research/phishing/domain-checks-r6a.json, 2026-12-13)

Unregistered by registry RDAP (rdap.nominet.uk for .uk, rdap.verisign.com for .com; controls google.co.uk and google.com answered 200) and by port-43 WHOIS (whois.nic.uk "No match ... has not been registered"; whois.verisign-grs.com "No match"; controls found), plus NXDOMAIN on Google and Cloudflare DNS: brackwater-homes.org.uk and brackwater.org.uk (org), dunwray.co.uk, dunwray-alerts.com and dunwray.com (third party; dunwray.com is not used, checked so the provider name has no live .com). microsoftonline.com recorded as real-service (data only). Exact-string web searches found no organisation or page for "Brackwater Homes" / "Brackwater Housing", "Dunwray" (nearest unrelated: Dawnray Management, Dunraven Holdings), "dunwray-alerts.com" / "dunwray.co.uk", or "Calvarth" (ISP name).

## Gate output for this case

`npx tsx scripts/validate-phishing.ts` and `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts`: no line for voice-message-link (and none for dunwray, brackwater, calvarth or AS6475x); both runs PASS for the whole set at the time of the run. `npx tsc --noEmit` clean; `npx vitest run src/lib/phishing` 188 of 188 passed.

## Open for the lead

- Registrar MarkMonitor for a mid-size telephony provider, and Safenames for the housing association, are real registrars used as data (same class as earlier cases). Change if you prefer one registrar name across the set.
- The SAML redirect shows the real login.microsoftonline.com host in proxy rows and the sandbox request list (as teams.microsoft.com already appears in voicemail-notification). The alternative was AD FS on the organisation's own domain; Entra keeps the "token from the device's sign-in session" evidence that mirrors the replay row of the malicious twin.
- The Entra row writes "Authentication protocol: SAML 2.0"; the Graph field value is `saml20`. Kept the readable form.
- The sandbox's IdP request is noted as "a sign-in page that asks for an account name. The sandbox stopped here." If the URL tool should not fetch a real Microsoft URL even in notes, drop that request; the proxy rows carry the evidence.
- The other notices of this morning (e2 to e4) from the new sender show the platform at work for several users; scope keeps only r.ashgrove optional because they are different messages, not copies of the reported one.
- No safety filter blocked anything.
