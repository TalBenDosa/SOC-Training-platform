# R6 notes, part C: partner-files-page

Expert, web, verdict legitimate. This is the web twin of the "sign in to see a shared document" pattern: a real Boxlane guest share from the organisation's own statutory auditor. Its malicious twins are network-message-page (a user-published page on pages.boxlane.net whose form posts offsite) and shared-file-viewer (a browser-in-the-browser page on a compromised partner site).

## Organisation (section 5 row)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Marsaleira Conservas | Canned fish producer (sardines, mackerel and tuna) | Portugal | about 260 staff | Google Workspace | marsaleira.pt | partner-files-page |

- Neither Portugal nor the sector is a victim org in section 5 or in r6-notes-a/b. Portugal appears in the platform only as the home of partner hosting (Ribalta, Serrabel).
- Users:
  - i.carvalhal@marsaleira.pt (Inês Carvalhal, Financial Controller, MC-WS-021, 10.31.4.21, Edge 159). She is the reporter.
  - r.queimado@marsaleira.pt (Rui, CFO, MC-WS-004). Shown as an address only.
- Partner: Esterlim & Associados, SROC, Lda. (statutory audit firm, Porto), esterlim.pt. The Audit Manager is Leonor Brásio, l.brasio@esterlim.pt.
- Time zone: Portugal maps to WET in timezone.ts, so every tool is labelled "WET (UTC+0)". The org's local time equals UTC in December.
- First draft and why it changed: the first draft used an Icelandic salmon farm (hraunvala.is, auditor vallholm.is). Iceland is not in COUNTRY_ZONE, so the page fell back to CET and showed every log time one hour off the case's own story. I moved the org to Portugal, which has a zone entry. The Icelandic names were never shipped. Their checks are listed below so they stay free.

## Network allocation used

| IP | ASN | Role |
|---|---|---|
| 192.0.2.70 | AS64544 (Boxlane Inc.), existing | share.boxlane.net, api.boxlane.net, dl.boxlane.net; boxlane.net block copied byte for byte from network-message-page |
| 192.0.2.183 | AS64544 (Boxlane Inc.) | mta-out-03.mail.boxlane.net, Boxlane's notification MTA (in the mail.boxlane.net SPF, with 192.0.2.182) |
| 198.51.100.186 | AS64760 (Calhandra Hosting, Lda., PT) | mail.esterlim.pt (Postfix plus Roundcube, DKIM signer) |
| 198.51.100.187 | AS64760 | esterlim.pt web A record |
| 203.0.113.212 | AS64761 (Mondegal Fibra S.A.) | Marsaleira office egress, Matosinhos |

Unused from my range: 192.0.2.181, 192.0.2.184-199, 198.51.100.185, 198.51.100.188-199, 203.0.113.210-211, 203.0.113.213-218, AS64762-AS64764.

## Case note

Inês reported a Boxlane guest-share page. The page names Leonor Brásio at Esterlim, shows the folder "Marsaleira interim audit 2026" (2 files) and has her address already filled in. It asks her to confirm the address to get a one-time code. She did this, entered the code and downloaded two PDFs. Then she remembered the training example.

What it gives the analyst:
- Proxy rows (e1-e7):
  - the page;
  - its script;
  - POST to api.boxlane.net/guest/v1/otp/request;
  - POST to api.boxlane.net/guest/v1/otp/verify;
  - the files list;
  - two PDFs from dl.boxlane.net.
- Workspace login rows (e8-e10).
- EDR FileCreated (e11, e12).
- Mail search:
  - the auditor's announcement on 3 Dec to both contacts (e13, e14, m1);
  - the Boxlane invitations to both (e15, e16, m2);
  - the code mail (e17).
- Records:
  - the engagement letter, clause 7.2, Boxlane workspace (e18);
  - two EDR file pages with pdfid counts (e19, e20).
- URL tool entries: the page, the form target (405 on GET) and the three footer links.
- Domain lookup:
  - boxlane.net (w1);
  - share.boxlane.net, api.boxlane.net and mail.boxlane.net (no WHOIS, subdomains);
  - esterlim.pt (w5).

Decoys:
- On the artifact:
  - s1, the token URL on a boxlane.net host;
  - s8, the prefilled address;
  - s6, "confirm your email, we send a code";
  - s10, the expiry line.
- On tool rows:
  - e4, the code POST;
  - e17, the code mail.

## Deciding evidence (clears in the key)

1. **brand_owned_domain** (w1, s7, e1):
   - boxlane.net WHOIS shows Boxlane Inc., MarkMonitor, 2012, and the *.boxlane.net DigiCert certificate.
   - The share and api hosts are on Boxlane's edge in AS64544.
   - The form posts to api.boxlane.net with no password field.
   - The service header reads x-bx-service: share-guest. That is not a pages.boxlane.net publication (those carry x-bxp-owner/x-bxp-published and the "Made with Boxlane Pages" badge).
   - The sandbox got the same 18,734 bytes as her browser, so there is no cloaking.
2. **aligned_auth** (e15, e16):
   - Boxlane's invitation passes DKIM d=mail.boxlane.net s=bx2026, aligned with From, plus SPF 192.0.2.183 and DMARC p=reject.
   - Reply-To is the auditor.
   - It went only to the two named contacts.
3. **expected_by_user** (e13, e14, e18):
   - The auditor announced this exact folder and the code step on 3 Dec from esterlim.pt, with aligned DKIM.
   - The engagement letter, clause 7.2, names the auditor's Boxlane workspace and the same two contacts.
4. **content_clean** (e19, e20, e11, e12, e6, e7):
   - Two plain PDFs, pdfid all zero including /URI 0. The sizes match between proxy and EDR.
   - No host follows the downloads. This is the check that separates it from the abused-share pattern, where a view-only document links on to an AiTM sign-in.
5. **usual_pattern** (e8, e9, e10):
   - The Workspace login log shows only morning office sign-ins with passkeys.
   - The guest code belongs to Boxlane, and no password of ours was used.

Actions:
- Required: notify_user. verify_out_of_band is optional.
- Wrong: block_url, block_ip, block_sender, purge_mailboxes, reset_credentials, revoke_downstream, report_brand, notify_partner, isolate_host.
- Scope is optional only (both recipients).

## References

- Microsoft Entra External ID, email one-time passcode authentication for B2B guests: https://learn.microsoft.com/entra/external-id/one-time-passcode
- Google Drive, sharing with visitors who have no Google account (verification code by email): https://support.google.com/drive/answer/9195194
- Microsoft Threat Intelligence, "File hosting services misused for identity phishing", 8 October 2024 (real share notifications from compromised vendor accounts, email OTP gate, view-only file linking to AiTM): https://www.microsoft.com/en-us/security/blog/2024/10/08/file-hosting-services-misused-for-identity-phishing/
- SharePoint and OneDrive integration with Entra B2B (guest OTP for external sharing): https://learn.microsoft.com/sharepoint/sharepoint-azureb2b-integration-preview

## Domain checks (all 2026-12-13, recorded in domain-checks-r6c.json)

| Domain | Role | Result | Method |
|---|---|---|---|
| marsaleira.pt | org | unregistered | No .pt RDAP in the IANA bootstrap. whois.dns.pt port 43 timed out from this host. dns.google and Cloudflare DoH: NXDOMAIN (control publico.pt resolves). Web search: no "Marsaleira". marsaleira.com: Verisign no match, RDAP 404. |
| esterlim.pt | third-party | unregistered | DoH NXDOMAIN on both resolvers. esterlim.com NXDOMAIN. Web search "Esterlim": nothing, not in the OROC SROC lists returned. |
| calhandra-host.pt | third-party (NS host) | unregistered | DoH NXDOMAIN. No "Calhandra Hosting" company found. |
| mondegal.pt | third-party (ISP name) | unregistered | DoH NXDOMAIN. No "Mondegal Fibra" company found. |
| boxlane.net | brand recheck | unregistered | Verisign WHOIS no match, RDAP 404 (control google.net 200), NXDOMAIN. |

Dropped names, checked and not shipped:
- hraunvala.is, vallholm.is, hrimnet.is, bruarnet.is: ISNIC RDAP 404 (control mbl.is 200), ISNIC WHOIS "No entries found", NXDOMAIN.
- hraunvala.com, vallholm.com: Verisign no match.

People searched, no match: "Leonor Brásio", "Inês Carvalhal", "Rui Queimado".

## Open questions

1. **.pt registry answer is missing.** The .pt registry WHOIS was unreachable from this host (port 43 timeout), and .pt has no RDAP. The four .pt records rest on NXDOMAIN at two resolvers plus web search. Earlier rounds recorded whois.dns.pt "No Match" for their .pt names. A rerun from another network would close this.
2. **mail.boxlane.net is new.** The shared boxlane.net block has no MX, SPF, DMARC or DKIM, so Boxlane's notification mail is sent from mail.boxlane.net, a subdomain entry with its own SPF, DMARC p=reject and DKIM key (selector bx2026). Any later case with Boxlane mail should reuse this exact entry and key.
3. **Canonical guest-share page.** This case first sets the look of Boxlane's guest-share page:
   - share.boxlane.net with an opaque token and inv=;
   - a read-only prefilled address and a "Send code" rect button in #0369A1;
   - footer Help, Privacy, Report abuse;
   - x-bx-service: share-guest.

   CASE-DESIGN section 7 could record it next to the Boxlane mail look.
4. **Missing countries in timezone.ts.** COUNTRY_ZONE in timezone.ts has no entry for Iceland (and other non-CET countries). A case set there silently shows CET times. Adding entries, or a gate that flags an unmapped country, would prevent this.
