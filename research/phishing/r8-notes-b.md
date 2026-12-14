# Round 8, designer B: meeting-app-download (2026-12-13)

Web, intermediate, malicious. Search-ad malvertising of a meeting app download: a sponsored search result leads to a copy of the meetro download page on a fresh look-alike host, and the download button redirects to an MSI on a second fresh host, signed by a publisher that is not Meetro Inc. The reporter saved the installer and opened it; SmartScreen warned and nothing ran. The intermediate web slot so far held only booking-card-page (a card form reached from a booking-platform message); this case has another lure (software update), another arrival path (search ad, no mail or message at all) and another payload (a file, not a form).

Files: `src/lib/phishing/cases/meeting-app-download.ts`, `src/lib/phishing/keys/meeting-app-download.ts`, the import and the array entry in both `index.ts` files, one line in `src/lib/phishing/timezone.ts` (Iceland), `research/phishing/domain-checks-r8b.json`. types.ts, brands.ts and CASE-DESIGN.md unchanged.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Hrímberg Drilling | Geothermal drilling contractor (wells for district heating and power plants) | Iceland | about 170 staff | Exchange Online (EU region) with Microsoft Entra ID; laptops managed with Intune and Microsoft Defender for Endpoint | hrimberg.is | meeting-app-download |

- Iceland and the sector are new to the set. Iceland was not in timezone.ts (partner-files-page moved away from it for that reason); added `Iceland: { std: "GMT", base: 0 }` to COUNTRY_ZONE (UTC+0 all year, no summer time). Every tool is labelled "GMT (UTC+0)", and local time equals UTC in the case.
- People (initial plus surname, this case only): v.hallbjornsdottir (Védís Hallbjörnsdóttir, Project Engineer, reporter, HRB-NB-0213, 10.12.4.213), k.brynjarsson (Ketill Brynjarsson, HRB-NB-0178, 10.12.4.178), a.sveinsdottir (Arndís Sveinsdóttir, IT administrator, HRB-NB-0102, 10.12.4.102). Service desk host servicedesk.hrimberg.is (subdomain of the org domain).
- No mail in the case, so no external banner and no tenant GUID were needed.

## Network allocation used

| IP | ASN | Role |
|---|---|---|
| 198.51.100.83 | AS64794 Halmstone Hosting LLC, US | meetro-desktop.com (download page) |
| 198.51.100.84 | AS64795 Ostrevia Networks s.r.o., CZ | swiftpkg-cdn.com (installer host) |
| 192.0.2.80 | AS64546 Meetro Inc. (existing) | meetro.io, block copied byte for byte from sso-session-page / speakers-checkin-invite |

Unused from my allocation: 192.0.2.30 to 192.0.2.36, 198.51.100.85 to 198.51.100.91, AS64793 (name Skerjanet ehf., IS, searched and reserved for the office egress, not shown because no tool needs an egress address). The search provider Lookwyse has no A record or ASN in the case (data only), so it needed no block.

Browser strings: victim and colleague Edge 159 on Windows (same string as other victims, never an attacker's string; G53 passes), the IT administrator Edge 158 on 2 December, the meetro app `meetro/6.3.9 (Windows NT 10.0; Win64; x64)`.

## Case note (section 6 style)

**meeting-app-download** (web, intermediate, Hrímberg Drilling, Iceland, malicious): meetro retired 6.3 and earlier on Monday 7 December (release notes of 1 December). On managed laptops in-app updates are off and 6.4.2 comes through Intune (available in the Company Portal since 3 December, required by 9 December 18:00). On Tuesday at 08:56 v.hallbjornsdottir's 6.3.9 app checked api.meetro.io and refused to join her 09:00 call; at 08:58 she searched Lookwyse for the meetro download and clicked the top, sponsored result. The ad click (ads.lookwyse.com) redirected straight to `meetro-desktop.com/download/windows?utm_source=lookwyse&...`, a copy of the meetro download page in meetro's look (version 6.4.2, the real retirement notice, footer links to meetro.io) plus one line meetro would not write ("100% safe download ... no viruses, no adware"). The button `/get/win64` 302s to `swiftpkg-cdn.com/f/7Kq2Lw9xRt/meetro-desktop-6.4.2-x64.msi`, a 6.5 MB MSI. Defender: Edge writes `Unconfirmed 418273.crdownload`, renames it to the MSI (FileOriginUrl on swiftpkg-cdn.com, referrer meetro-desktop.com), then at 08:59:27 a SmartScreenAppWarning when she opened it, and nothing after: no override, no msiexec, no connection. DeviceFileCertificateInfo: signer Penlowe Systems Ltd (certificate created 19 November, issuer Sectigo Public Code Signing CA EV R36, trusted chain). The Intune package of the real 6.4.2: 112.8 MB from dl.meetro.io, signer Meetro Inc. (DigiCert). k.brynjarsson reached the same page through the same ad on 7 December, fetched nothing from /get/win64, and installed 6.4.2 from the Company Portal 11 minutes later. a.sveinsdottir clicked meetro's own sponsored result on 2 December, which went to meetro.io and dl.meetro.io: the Intune package is that download.

## Deciding evidence (why the ticket and the artifact alone do not decide)

- The ticket names no domain and pastes no URL; it says only that she searched, opened a download page, saved the installer and asks whether the page is the right place. It does not say whether the file ran or what it was.
- The artifact is a faithful copy: right brand look, right current version, a true retirement notice, footer and side links that all reach meetro.io, a padlock. Its visible tells are the host name in the address bar (required, the one loud cue allowed at intermediate) and the "100% safe" line (bonus). A host of the form brand-plus-word is not proof by itself; vendors do run such domains.
- What decides it sits only in tools:
  - Domain lookup (w1, w2): meetro-desktop.com registered 2026-12-03 (Porkbun, owner redacted, registrar name servers), Let's Encrypt YR1 notBefore 2026-12-03 20:12, CT 2026-12-03, one engine "Newly registered"; swiftpkg-cdn.com registered 2026-12-02 (Dynadot), Let's Encrypt YR2 2026-12-02 23:40, all engines unrated; against meetro.io (2015, Meetro Inc.).
  - The installer (e27, e26, e18 against e28, e29): signer Penlowe Systems Ltd, not Meetro Inc.; origin swiftpkg-cdn.com through a redirect that only the URL tool and proxy show (the button's own href stays on the page's host); 6,482,944 bytes against 112,846,336.
- The aftermath stays light, as briefed: the endpoint rows show the file written and SmartScreen warning, nothing started. payload_ran is not in the key.

## Key summary

- Required: lookalike_domain (s1 and the page rows, loud, the single allowed), new_domain (decides; w1, w2 and the page and file rows), brand_inconsistency (decides; the signer record e27, the DeviceFileEvents origin e26, the file row e18). The signer finding uses brand_inconsistency ("Branding, footer or signature does not match the real sender"), the nearest existing label; see open question 1.
- Bonus: language_errors on s7 (accepts brand_inconsistency), bad_reputation on the SmartScreen row e25 and w1, user_clicked on e18, e24 (her download) and e7 (the colleague's open).
- Decoys (6): s4 version 6.4.2, s8 retirement notice, s12 release-notes link, e12 the search provider's ad click redirect, e10 her meetro app's version check, e2 the IT administrator's click on meetro's own ad.
- Clears: w3 meetro.io (brand_owned_domain); e29, e28, e4 the genuine package, its signature and its download (real_infrastructure, accepts brand_owned_domain and approved_change).
- Actions required: block_url, block_hash, check_clicks, notify_user, report_brand. Optional: block_ip, warn_recipients, confirm_with_user, escalate_tier2. Wrong: isolate_host (nothing ran: no override, no msiexec, no connection), reset_credentials (nothing typed, nothing ran), block_sender and purge_mailboxes (there is no message). No new action ids.
- Scope (G46 light): empty. Accounts offered: a.sveinsdottir, k.brynjarsson, v.hallbjornsdottir; the right answer is none.

## References (checked 2026-12-13)

- FBI IC3 PSA I-122122-PSA, "Cyber Criminals Impersonating Brands Using Search Engine Advertisement Services to Defraud Users", 21 December 2022: https://www.ic3.gov/PSA/2022/PSA221221
- Malwarebytes ThreatDown, "PSA: Ongoing Webex malvertising campaign drops BatLoader", 13 September 2023 (top search ad showing the brand's site, Firebase tracking template, a fingerprinting redirect, MSI installer from a copied download page): https://www.threatdown.com/blog/ongoing-webex-malvertising-drops-batloader/
- Malwarebytes ThreatDown, "Malvertisers zoom in on cryptocurrencies and initial access", 13 December 2023 (meeting-app ads with the brand's display URL, tracking-template cloaking, look-alike hosts such as brand-plus-word domains, ZIP and MSIX installers): https://www.threatdown.com/blog/malvertisers-zoom-in-on-cryptocurrencies-and-initial-access/
- Microsoft Threat Intelligence, "Financially motivated threat actors misusing App Installer", 28 December 2023 (Storm-1113 search ads mimicking a meeting app, signed malicious MSIX packages): https://www.microsoft.com/en-us/security/blog/2023/12/28/financially-motivated-threat-actors-misusing-app-installer/
- Microsoft Threat Intelligence, "Malvertising campaign leads to info stealers hosted on GitHub", 6 March 2025 (malvertising redirect chains to payloads on separate hosts): https://www.microsoft.com/en-us/security/blog/2025/03/06/malvertising-campaign-leads-to-info-stealers-hosted-on-github/
- Microsoft Learn, DeviceFileCertificateInfo and DeviceFileEvents (columns Signer, Issuer, CertificateCreationTime, IsTrusted; FileOriginUrl, FileOriginReferrerUrl, FileOriginIP, PreviousFileName): https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table , https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table
- Microsoft Tech Community, hunting for SmartScreen events (SmartScreenAppWarning when a user runs a low-reputation executable, SmartScreenUserOverride when the user ignores the warning and runs it): https://techcommunity.microsoft.com/discussions/microsoftdefenderatp/advanced-hunting-for-smartscreen-events/1553760

Real product and company names appear only in this file and in the key's reference text, never on the artifact.

## Domain and name checks (research/phishing/domain-checks-r8b.json, 2026-12-13)

Unregistered by RDAP (rdap.isnic.is for .is with control isnic.is 200; rdap.verisign.com for .com with control google.com 200) and NXDOMAIN for NS on dns.google and cloudflare-dns.com; exact-string web searches empty: hrimberg.is (org), meetro-desktop.com and swiftpkg-cdn.com (attacker), lookwyse.com (fictional search provider, data only). Names searched with no company found: Penlowe Systems Ltd (signer), Halmstone Hosting LLC, Ostrevia Networks s.r.o., Skerjanet ehf. Rejected: seekvane.com (registered), Sudravik (reads as the real village Súðavík), Tarnwick (already Tarnwick Hosting in wallet-activity-review), Corvanta (too close to corvana.io). Gate G12 passes.

## Gate results

- `npx tsx scripts/validate-phishing.ts`: PASS (44 cases, 44 keys), no line for meeting-app-download.
- `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts`: PASS, no line for meeting-app-download.
- `npx tsc --noEmit`: clean.
- `npx vitest run src/lib/phishing src/app/api/phishing`: 12 files, 233 tests passed.
- During the first run the set failed once on `line-transfer-text: key without a registered case` (another designer's case in progress); it cleared when that case was registered. Not touched.

## Open questions for the lead

1. Indicator label for the installer. No type says "the file is signed by someone other than the vendor, or served from a host the vendor does not use". I used brand_inconsistency (its label names "signature") with the proof in Defender records. A web-and-email type such as `installer_mismatch` ("Download signed by another publisher or served from a host the vendor does not use", family Web page, lowest required level intermediate) would read more naturally; I did not add it because types.ts is shared this round.
2. SmartScreen row shape: the ActionType SmartScreenAppWarning comes from Microsoft's hunting guidance; the initiating process (smartscreen.exe, parent explorer.exe) is my modelling choice. Microsoft does not document the initiating process for this ActionType on the current DeviceEvents page. Edge's own download-reputation prompt is not modelled.
3. The ad click URL (ads.lookwyse.com) is in the URL tool although it is not on the artifact (as go.meetro.io in sso-session-page). It replays to the same page. A real ad click is often single-use; say if you prefer the replay to answer "expired".
4. Section 7 could gain a meetro web look (page #F2F9FB, cyan hero #0891B2, pill button, Help Centre / Privacy / Terms, "© 2026 Meetro Inc.") and the genuine Windows source dl.meetro.io with signer Meetro Inc. (DigiCert). The copied page in this case is the attacker's; the genuine download page is described only in the URL tool.
5. Registering a case takes two lines per index file (import plus array entry), not one.
6. No safety filter blocked anything; the fallback (car park QR to a Paylio checkout copy) was not needed.
