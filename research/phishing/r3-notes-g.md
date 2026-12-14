# Round 3, designer G: notes for the lead

One new case: `fare-systems-list-post` (expert, email, legitimate). Files: `src/lib/phishing/cases/fare-systems-list-post.ts`, `src/lib/phishing/keys/fare-systems-list-post.ts`, one line each in `cases/index.ts` and `keys/index.ts`, `research/phishing/domain-checks-r3g.json`.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Dopravní podnik Korvany | City public transport operator (trams and buses) | Czechia | about 1,100 staff | Exchange Online (EU region) | dpkorvany.cz | fare-systems-list-post |

Banner (one per organisation): "External email: this message came from outside Dopravní podnik Korvany. Check the sender before you open links or attachments."
Tenant: `X-MS-Exchange-CrossTenant-Id` 0c74758a-2547-47ac-82d1-18a4fe196b7d, EURPRD03 hosts (MX hop DB1PEPF000509F3.mail.protection.outlook.com). Time zone CET (Europe/Prague).
People (one case only): t.vesela (Tereza Veselá, Fare Systems Engineer, reporter), m.hrubes (Martin Hrubeš, Head of Fare Collection), l.kratochvil (Lukáš Kratochvíl), k.benes (Microsoft 365 administrator). Outside: Owen Tredwell, Fare Systems Lead, Halvemere Tramways (UK).

One-off fictional organisations for section 7 (never branding on an artifact beyond their own names):
- Lumetram (Lumetram AISBL, association of European tram and light-rail operators, Brussels): lumetram.org, list server mail.lists.lumetram.org 192.0.2.245 (Mailman 3.3.10, Postfix, OpenDKIM s=lm2026, ARC s=arc2026), www 192.0.2.247; hosted at **Senneveld Hosting SRL, AS64680, Belgium**.
- Halvemere Tramways Ltd (UK tram operator): halvemere-tramways.co.uk, p=reject, mail gateway mx2 192.0.2.246 (Postfix with OpenDKIM s=hm2025), www 192.0.2.248; network **Brackfield Networks Ltd, AS64681, United Kingdom**.
AS64682 is not used. 192.0.2.249 to .254 are not used (192.0.2.250 is a platform company office address in section 5 and stays untouched).

## Case note (section 6 style)

**fare-systems-list-post** (expert, email, legitimate). A post by a fare-systems lead at a UK tram operator to the fare-ops list of Lumetram, the operators' association our organisation belongs to. Mailman 3 re-sends it: subject prefix `[fare-ops]`, footer appended, envelope `fare-ops-bounces@lists.lumetram.org`, a new DKIM signature d=lumetram.org, and, before any change, an ARC set i=1 (d=lumetram.org, cv=none) that records the honest upstream results (dkim=pass for the author's signature with its header.b=, spf=pass from 192.0.2.246, dmarc=pass). Our tenant trusts lumetram.org as an ARC sealer, so the stamp reads `dmarc=fail action=none ... compauth=pass reason=130`, and Microsoft's own ARC-Authentication-Results i=2 carries `arc=pass (0 oda=1 ltdi=1 ...)`. The reporter asks whether the post "really comes from him" because he asks for validator counts and rollout dates.

Teaches: DMARC fail is not a verdict on list mail; read the ARC chain; check that the sealer is one the tenant trusts and why; which of several DKIM signatures counts; a body-hash failure (the message changed after signing) is not a signature forgery.

### Deciding evidence (why the ticket and the artifact alone do not decide)
The artifact is a plain list post with a subject tag, a footer and an external banner; the ticket is the user's question in her own words. Nothing on screen separates a list post from a forged one. The proof is a join:
1. Headers + records on the sealer domain: `ARC-Seal: i=1; ... d=lumetram.org; s=arc2026` (h1) = `ArcTrustedSealers: lumetram.org` in the tenant's ARC settings (e8), set by change CHG0012947 (e9), whose reason is the March 2025 Junk row in mail search (e7). That is why the stamp says compauth=pass reason=130 and Microsoft's AAR i=2 says oda=1.
2. Verify signatures + headers + DNS on the signature and the IP: the ARC instance verifies (seal and message signature, cv=none); its AAR (h2) records dkim=pass header.b=0D2nXS1f, which is the start of the b= of the author's DKIM-Signature (h3) in the same source; and spf=pass from 192.0.2.246, which is the Received hop from mx2.halvemere-tramways.co.uk (h6) and the only address in halvemere-tramways.co.uk's SPF record. The author's signature now fails on the body hash only (key found), because of the footer.
3. Mail search + records on the subscription: the welcome message (e6, openable m1) on 26 November, the membership register (e10, she attended the 18-19 November meeting), and the same author's earlier list post (e4, openable m2) with the same path and results.

### Authentication row (section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= (worksheet) | SPF | DKIM | DMARC | Stamp |
|---|---|---|---|---|---|---|---|---|
| fare-systems-list-post | 192.0.2.245 | lists.lumetram.org | halvemere-tramways.co.uk | lumetram.org (first signature; verifies, not aligned). Second: halvemere-tramways.co.uk, body hash fails | pass, not aligned | pass, not aligned | fail (p=reject), compauth=pass reason=130 via trusted ARC sealer | Exchange Online: Authentication-Results + Received-SPF + Microsoft ARC set i=2 (oda=1) |

### Key
- Indicators: none. Decoys (7): s1 From (DMARC fails), h3 author's DKIM, s2 subject tag, s14 footer link, h5 Return-Path, s7 the request for counts and dates, s4 banner.
- Clears (3): h1/h2/h6/h4 aligned_auth (accept real_infrastructure); e8/e9 approved_change (accept real_infrastructure); e6/e4/e10 consented_sender (accept known_thread).
- Actions: required notify_user, release_message (it sits in Reported); wrong purge_mailboxes, block_sender, report_brand, block_url, mark_spam, reset_credentials.
- Scope: empty; optional recipients t.vesela, m.hrubes, l.kratochvil (the three staff on the list).
- authDecisive not set: DMARC fails and the verdict is legitimate, so the worksheet is not what decides; ARC does.

### Reference
RFC 7960 (DMARC and indirect mail flows, section 3.2.3 mailing lists); RFC 8617 (ARC); Microsoft Learn "Configure trusted ARC sealers" (example `dkim=fail (body hash did not verify) header.d=contoso.com;dmarc=fail action=none header.from=contoso.com;compauth=pass reason=130`, and `arc=pass` with `oda=1` in the last ARC-Authentication-Results) and "Anti-spam message headers" (reason 130: the ARC result from a trusted ARC sealer overrode the DMARC failure). Exchange Online writes one `dkim=` result per signature, separated by semicolons. The `action=` value follows Microsoft's own trusted-sealer example (`action=none`): the DMARC policy was not applied because the ARC override passed compauth; `oreject` would mean the reject was turned into junk, which is what happened before the change (e7).

## Open for the lead

1. **Worksheet `dkimDomain` when no signature aligns.** The brief asked for "the one that passes and aligns, or the author's if none aligns". The gate (`checkAuth`) compares `dkimDomain` with the FIRST DKIM-Signature in the raw source, and a list's signing server always adds its signature above the author's (OpenDKIM inserts at the top). To pass the gate with realistic headers the key says `dkimDomain: lumetram.org, dkimValid: true, dkimAligned: false`, and `auth.explain` names both signatures. The worksheet help ("If there are several, the one that passes and aligns") does not say what to write when none aligns; a learner who writes the author's domain loses that field. Suggest one rule in both `grade.ts` help and the gate: "if none aligns, the first (topmost) DKIM-Signature", or let `authFieldOk` accept any `d=` present when `dkimAligned` is false.
2. **Header spots on our stamp are impossible.** `spotsOf` in the gate checks `headerSpots` against the unmerged `rawHeaders`, while `clientCase` keeps spots against the merged headers. So `dmarc=fail` and `compauth=pass reason=130` (both in the stamp) cannot be a decoy or clear spot; the dmarc decoy sits on the From (s1) instead. If the gate checked the merged headers, spots on our own stamp lines would work at every level.
3. **Grader observation (set-wide, not this case).** A careless submission (verdict malicious, two decoys flagged, purge and block, a recipient in scope) scores 47: indicators 20 of 30 although only decoys were flagged and the key has no indicators, and scope 15 of 15 although a recipient was selected against an empty scope. A perfect submission scores 100. Worth a look in `grade.ts` for non-malicious keys.
4. CASE-DESIGN additions: the organisation row, the two one-off organisations and their ASNs above, Senneveld Hosting SRL and Brackfield Networks Ltd in the provider list, and the authentication row.
