# Round 8, designer C: portal-check-page

Case `portal-check-page`. Channel web, level advanced, verdict legitimate. It is the second advanced web case and the first legitimate one at that level. It does not repeat the existing legitimate web patterns: it is not an SSO page on a new domain (staff-sign-in-address) and not a guest file share with an emailed code (partner-files-page).

Pattern: a real bot-management check ("verify you are human") in front of a supplier's trade portal. ClickFix pages open with the same screen, so the artifact alone cannot decide.

## Organisation (section 5 row)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Brnistra Yachting | Yacht charter operator (sailing fleet in two marinas) | Croatia | about 95 staff | Google Workspace | brnistra-yachting.com | portal-check-page |

- Croatia is not a victim country in section 5, in r6/r7, or in the two other round-8 cases (Luxembourg, Iceland). Croatia is already in `CET_COUNTRIES`, so timezone.ts needed no change. Every tool is labelled "CET (UTC+1)".
- The organisation uses a .com domain, as Croatian tourism businesses often do. .hr has no RDAP service in the IANA bootstrap, so a .com name lets the registry check run as briefed.
- Users (one case only):
  - t.vuletin@brnistra-yachting.com: Tena Vuletin, Fleet Technical Coordinator, Split base, laptop BY-NB-022 (10.52.0.22). She is the reporter. Chrome 159 today, Chrome 158 on 24 November.
  - l.mardesic@brnistra-yachting.com: Lovre Mardešić, purchasing, laptop BY-NB-007 (10.52.0.7), Edge 159.
- Supplier (data only): Brontemar S.p.A., a marine equipment wholesaler in Trieste, Italy, at brontemar.com. Its trade portal is portal.brontemar.com, and its portal mail comes from portal@brontemar.com through mx-out.brontemar.com.
- Bot-protection provider (data only, not in brands.ts): Velquard B.V., Netherlands, at velquard.net. Its check page is our own design: host name heading, one-line explanation, status line, one button, reference ID, "Performance and security by Velquard". The response headers are its own (`x-vq-mitigated: challenge`, `x-vq-rid`, `vq_clearance` cookie, reserved path `/.vq/challenge/v3/`). No real vendor's copy, layout, names or header names are used.
- Hosting (data only): Carsolink Hosting S.r.l., Italy. It runs the name servers and the mail relay of brontemar.com.

## Network allocation used

| IP | ASN | Role |
|---|---|---|
| 203.0.113.190 | AS64796 (Velquard B.V., NL) | edge-ams-190.velquard.net; A record of portal.brontemar.com (via CNAME brontemar.edge.velquard.net) |
| 203.0.113.191 | AS64796 | edge-ams-191.velquard.net; second A record of the portal |
| 203.0.113.192 | AS64796 | velquard.net and challenge.velquard.net (the check script and the session call) |
| 198.51.100.189 | AS64797 (Carsolink Hosting S.r.l., IT) | mx-out.brontemar.com, the sending relay (in the brontemar.com SPF) |
| 198.51.100.188 | AS64797 | mx.brontemar.com, the inbound MX (named in SPF only) |
| 198.51.100.190 | AS64797 | brontemar.com web A record |

Unused from my range: 198.51.100.191-199, 203.0.113.189, 203.0.113.193-211 and AS64798. No office egress address is needed: the case has no sign-in log, and the proxy logs internal client addresses.

## Case note

**The ticket.** t.vuletin opened the quote link in this morning's mail from Brontemar. A check page came up and she pressed its button. She then remembered the news about verify-you-are-human pages and reported the page. The ticket says neither what happened after the button nor whether she ran anything.

**The artifact.** The analysis browser replayed the link at 09:41. The artifact is the first screen of that replay, served with HTTP 403:
- the host name;
- "Before the page opens, we check that this visit comes from a person.";
- "Checking your browser before you continue";
- an "I am human" button;
- a reference ID;
- "Performance and security by Velquard".

**What the tools show.**
- **Page source.** One small settings object and one script from challenge.velquard.net. The form posts to /.vq/challenge/v3/verify on the same host. There is no clipboard call and no instruction text.
- **URLs tool.**
  - The page itself: the sandbox pressed the button and got a POST to verify, a 302 back to the quote with a clearance cookie, then the quote page (23 lines, EUR 18,406.20 excluding VAT, reverse charge).
  - The sandbox's API counts: navigator.clipboard 0, document.execCommand 0. The clipboard was empty, there was no download and no process outside the browser.
  - orchestrate.js: a text search finds 0 clipboard, execCommand, powershell or mshta.
  - The verify endpoint answers 405 to a GET.
  - Velquard's help page says a check never asks you to copy, run or download anything.
- **Proxy.**
  - Today (e11 to e17): her 403 check page, the script, the session POST, the verify POST with its 302, the quote page, the portal script and the lines request.
  - The same sequence on 24 November, for her and quote Q-26-03981 (e1 to e5).
  - The same sequence on 3 December, for l.mardesic and order SO-26-11872 (e6 to e10).
- **EDR timeline** (e18 to e22). It is filtered to processes started by explorer.exe in her session, and to connections to the three Velquard addresses. It shows Chrome and Teams before the visit, two Chrome connections at 09:12, and Excel opening her own parts list at 09:20.
- **Mail search.** Earlier portal mails (e23, e24) and today's quote mail (e25, openable as m1). The quote mail has full Gmail-side headers: DKIM d=brontemar.com s=bm2026, SPF for 198.51.100.189, DMARC p=reject, all aligned and derivable from the DNS records.
- **Records.**
  - ERP RFQ-2026-0312 (e26).
  - Vendor master V-10044 (e27): ordering through the portal since January 2022.
  - The company DNS resolver log (e28): the CNAME into the Velquard edge.
  - Defender advanced hunting (e29): DeviceRegistryEvents RunMRU, with one row only, from 17 November ("control printers\1").
- **Domain lookup.**
  - brontemar.com (w1): Brontemar S.p.A., 2008.
  - portal.brontemar.com: AS64796, first seen 2021, Let's Encrypt YR1 certificate for the host.
  - velquard.net (w3): Velquard B.V., 2013, DigiCert certificate of 199 days.
  - challenge.velquard.net.

### Why the ticket and the artifact alone do not decide

- The first screen is exactly how a ClickFix page opens. Microsoft and Proofpoint describe fake "verify you are human" pages with one button that copy a command and then show the paste-and-run steps.
- The host is the supplier's real, old domain. But ClickFix pages are often served from real, broken-into websites (Microsoft 2025; NCSC NZ 2026), so the domain does not clear the page.
- The ticket says she pressed the button and says nothing about what came next.
- The decision comes only from these sources:
  - what the page does after the button: the page source, the sandbox and her own proxy rows;
  - who runs the host: the resolver CNAME, both WHOIS records and the certificate;
  - the same check seen earlier by two users;
  - the expected quote mail and the RFQ;
  - the endpoint: no explorer.exe-started shell, and RunMRU unchanged since 17 November.

## Key summary

**Verdict and indicators.** Verdict legitimate, 0 indicators.

**Clears.** All five are proven by tool rows or WHOIS blocks:
1. content_clean (accept real_infrastructure) on e14, e15 and e12: the form posts to the same host and the answer is a 302 back to the quote. The sandbox shows no clipboard call, no download and no process, and the script search is empty.
2. real_infrastructure (accept brand_owned_domain) on w1, w3 and e28: both WHOIS records, and the CNAME into AS64796.
3. expected_by_user (accept aligned_auth, known_thread) on e25 and e26: the aligned quote mail answers her RFQ.
4. usual_pattern (accept real_infrastructure) on e1, e4, e5, e6, e9, e10 and e27: the same check on 24 November and 3 December, and the vendor master.
5. usual_pattern (accept content_clean, opened_no_data) on e22, e20, e21 and e29: no shell after the visit, and RunMRU unchanged.

**Decoys.** Seven in total, four of them on the artifact:
- s3: the human-check line;
- s4: "Checking your browser";
- s6: the reference ID;
- s8: the unfamiliar provider name;
- e11: the 403 status;
- e13: a POST to another domain (the session call);
- e14: the 2.2 KB POST after the click, which is the check's answer.

**Bonus.** None.

**Actions.**
- Required: notify_user.
- Optional: verify_out_of_band and confirm_with_user.
- Wrong: block_url, block_ip, block_sender, isolate_host, reimage_device, revoke_device_token, reset_credentials, block_hash, purge_mailboxes, report_brand, notify_partner and warn_recipients. The summary gives the reasons:
  - blocking the portal stops purchasing during the winter refit;
  - blocking the Velquard addresses cuts every other site behind that provider;
  - isolating or rebuilding a laptop on which nothing ran costs a working day and proves nothing.
- No existing action ids were changed and no new ones were added.

**Scope.** Recipients, accounts and hosts are all empty. Her address is an optional recipient.

## References (checked 2026-12-13)

- Microsoft Threat Intelligence, "Think before you Click(Fix): Analyzing the ClickFix social engineering technique", 21 August 2025. It covers fake CAPTCHA and Turnstile pages, navigator.clipboard.writeText, the Run dialog as part of explorer.exe, RunMRU hunting, alert names, and compromised legitimate sites (Storm-0249 from March 2025): https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/
- Proofpoint, "Security Brief: ClickFix Social Engineering Technique Floods Threat Landscape", November 2024 (page metadata 14 November, structured data 18 November). It describes the "Verify You Are Human" variant built on the open-source reCAPTCHA Phish tool: https://www.proofpoint.com/us/blog/threat-insight/security-brief-clickfix-social-engineering-technique-floods-threat-landscape
- Proofpoint, "From Clipboard to Compromise: A PowerShell Self-Pwn", 2024 (background, not cited in the key): https://www.proofpoint.com/us/blog/threat-insight/clipboard-compromise-powershell-self-pwn
- HHS HC3 Sector Alert "ClickFix Attacks", 29 October 2024, TLP:CLEAR, report 202410291500 (the PDF answered 403 to the fetch; the date and id come from the HC3 products listing): https://www.hhs.gov/sites/default/files/clickfix-attacks-sector-alert-tlpclear.pdf
- NCSC New Zealand, "Compromised Websites Serving ClickFix Pages", 2 September 2026. It covers fake CAPTCHA and Turnstile pages on compromised WordPress sites, and script that copies PowerShell or shell commands to the clipboard: https://www.ncsc.govt.nz/alerts/compromised-websites-serving-clickfix-pages/
- Cloudflare developer docs, "Detect a Challenge Page response". A challenge page response carries cf-mitigated: challenge and is text/html. The docs give no status code, so the key says only "often an error status, 403 is common". This is a neutral teaching reference, in the debrief only: https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/

## Domain checks (research/phishing/domain-checks-r8c.json, 2026-12-13)

Every domain got the same three checks: RDAP at rdap.verisign.com, an NS lookup over DoH at dns.google and cloudflare-dns.com, and an exact-string web search. The RDAP control was google.com (200) for .com names and google.net (200) for .net names.

| Domain | Role | RDAP | DoH NS (both resolvers) | Web search | Also checked |
|---|---|---|---|---|---|
| brnistra-yachting.com | org | 404 | NXDOMAIN | nothing | brnistra.com and brnistrayachting.com: RDAP 404 |
| brontemar.com | third-party (supplier) | 404 | NXDOMAIN | "Brontemar" and the domain: nothing | none |
| velquard.net | third-party (provider) | 404 | NXDOMAIN | "Velquard": nothing | velquard.com: RDAP 404, NXDOMAIN |
| carsolink.net | third-party (name-server host) | 404 | NXDOMAIN | "Carsolink" hosting: nothing | none |

Dropped names, checked and not shipped:
- Wardlume: wardlume.com is registered (RDAP 200, a live site behind a CDN), although wardlume.net is free. Dropped so that no name points at someone's site.
- Halmora: halmora.com is registered. Dropped.
- Calvessa and Orsavela: the .com names are registered. Not used.

Names searched, no match: "Tena Vuletin", "Lovre Mardešić", "Mosornet" (the ISP name was not needed in the end). "Karlo Matošić" was dropped because Matošić is the surname of well-known Hajduk Split footballers.

## Gate results

- `npx tsx scripts/validate-phishing.ts`: PASS (45 cases, 45 keys, including the two other round-8 cases in the tree).
- `PHISH_GATE_STRICT=1`: PASS.
- `npx tsc --noEmit`: clean.
- `npx vitest run src/lib/phishing src/app/api/phishing`: 12 files, 235 tests passed.
- Fixed during the run: G23. The Postfix long queue id of the quote mail now encodes 08:05:15 UTC (built with scripts/phish-qid.ts).

## Open questions for the lead

1. **No ClickFix label.** There is no indicator type for "the page tells you to paste or run a command" (ClickFix: clipboard write plus Run dialog, terminal or PowerShell instructions). This case does not need one. A malicious mirror of it would: payload_ran covers only the aftermath, and html_smuggling and fake_browser_ui do not fit. Suggest adding `paste_and_run` (Web page family, web and email) when the mirror is built.
2. **Twin gap.** No malicious case shows the same Velquard check page leading to a ClickFix step. A learner who has seen the whole set could decide this case from the look. The mirror would be: a compromised small-business site whose overlay imitates the check, copies a command, then a powershell or mshta row from explorer.exe and a RunMRU row. It would close the gap the same way partner-files-page's mirror would.
3. **Form label.** `spots.tsx` labels every form block "Sign-in form" (aria label). The check page uses a form with no fields and a submit button "I am human", because that is what the widget does (it posts to the verify address). A neutral label such as "Form" would be more accurate for this case. I did not change shared code.
4. **Velquard as a set-wide provider.** If later cases use a bot-protection or CDN provider, reuse this one with the same values: Velquard B.V., NL, AS64796, edge 203.0.113.190-192, `x-vq-*` headers, reserved path `/.vq/challenge/v3/`, and check-page layout. CASE-DESIGN section 7 could record it next to the brands.
5. **Defender on a Google Workspace organisation.** The organisation runs Google Workspace mail with Microsoft Defender for Endpoint on its laptops (advanced hunting DeviceRegistryEvents). This mix is common, but say so if the set prefers a generic EDR name for non-Microsoft tenants.
