# Phishing playtest round 2: verified findings and fix list

Owner: soc-phishing-lead. Branch `feat/phishing-investigation` at HEAD 69182294, local only, not pushed.
Inputs: `C:/dev/phish-playtest/reports-v2/*.md`, `subs-v2/`, `grades-v2.json`, round 1 (`reports/`, `grades.json`, `research/phishing/PLAYTEST-2026-12-11-he.md`).
Checks run: the gate (`npx tsx scripts/validate-phishing.ts`, PASS 27 cases, 27 keys), a full inventory of every case and key, a per-flag regrade of the low scores with the real grader, and a source read of `grade.ts`, `collect.ts`, `types.ts`, `PhishInvestigation.tsx` and `ToolsPanel.tsx`.
External sources checked this session:
- Microsoft, anti-spam message headers: https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo
- Chrome two-week release cycle (posted 3 Mar 2026): https://developer.chrome.com/blog/chrome-two-week-release
- Bundesnetzagentur, number manipulation rule from 1 Dec 2022: https://www.bundesnetzagentur.de/SharedDocs/Pressemitteilungen/EN/2022/20221129_NumberManipulation.html

Status words: CONFIRMED (true, fix it), PARTLY (true in part, or true but low value), REJECTED (not a defect).

---

## 1. Where the round 2 points were lost

41 graded submissions, 153.6 points lost in total:

| Component | Points lost |
|---|---|
| Indicators | 81.6 |
| Actions | 45.0 |
| Scope | 27.0 |
| Verdict | 0 |
| Worksheet | 0 |

No verdict was wrong, and no worksheet field was wrong. Regrading the low scores flag by flag shows that most of the indicator, scope and action losses come from key, grader and form defects (F1 to F6 below), not from learners missing evidence. Examples:
- tier2 voicemail-notification (81): 6 rows of the EDR chain flagged `payload_ran` (rundll32, scheduled task, beacons) were graded "benign", -3 each.
- tier2 sso-session-page (95): `account_misused` on the replayed-session rows e7, e8 and e9 got nothing.
- tier3 network-message-page (82): `lookalike_domain` and `new_domain` on the lure's mail row e4 were graded "benign", although the key requires blocking that same sender.
- tier1 and tier3 wallet-sign-in-notice (93): ticking s.roth under "Who received it" cost 7.5, although he did receive it.
- tier3 corporate-card-alert-text (87): the laptop that the key's own summary blames was graded as a wrong host.
- tier2 shared-file-viewer (77): `a.fauvel@...` versus `a.fauvel` cost scope and action points for the same account.

The round 2 drop from 99.3 to 96.3 is therefore mostly grader noise. It is not evidence that the levels separate better.

---

## 2. Every finding, verified

### Specialist (worksheet and headers)

| # | Finding | Status | Reason | Fix id |
|---|---|---|---|---|
| S1 | spfAligned / dkimAligned undefined when SPF fails | CONFIRMED, high | `grade.ts` AUTH_FIELDS help says "same organisational domain" and then "only a passing result counts". The fintech key has `spfAligned: true` with `spfAuthorizes: false` (domain match). mailbox-storage has `dkimAligned: false` with no signature. Two semantics live in one field. | W1 |
| S2 | dkimValid at advanced: "prove the key with DNS query" | CONFIRMED, high | A published key does not show that bh= and b= verify (RFC 6376 section 6.1.3). Every advanced learner guessed "Yes". | W2 |
| S3 | Exchange Online writes no authserv-id | CONFIRMED, medium | Microsoft's documented A-R syntax starts with `spf=`. Our data already omits it (`gateway.authservId` is omitted for EXO, per types.ts), but the AUTH_FIELDS help and the README teach "our authserv-id". Also, the README says our gateway adds "its ARC set": EXO does not seal inbound mail to its own mailboxes (PARTLY, low; wording only). | W3 |
| S4 | mailbox-storage stamp should be `dmarc=bestguesspass`, `compauth=pass reason=109` | CONFIRMED, medium | No DMARC record, SPF passes and aligns. Microsoft: bestguesspass = "no DMARC TXT record ... would pass"; reason 109 = "no DMARC record, the message would pass anyway". The case shows `dmarc=none ... reason=100`. | D1 |
| S5 | ergonomic-chair-sale e5: click at 10:06:44 CET (09:06:44 UTC) before delivery to t.wagenknecht at 09:11:37 UTC | CONFIRMED, medium | Checked in the case file. | D2 |
| S6 | ergonomic-chair-sale: `u=8f2kq7` is f.brenner's token, reused in t.wagenknecht's click | CONFIRMED, medium | SHOP and QUOTE constants carry `u=8f2kq7`, which is also f.brenner's Return-Path and unsubscribe id. | D2 |
| S7 | 16 October 2026 is a Friday, the quote says Thursday | CONFIRMED, medium | Calendar check. container-booking-reply s12 and the second quote line. | D3 |
| S8 | October rows labelled CET (UTC+1) | CONFIRMED, low | DST ends 25 Oct 2026. Affected mail rows: container e2/e3 (16 Oct), fintech e3 (6 Oct), supplier (8 Oct), wallet-sign-in (22 Sep). | D4 |
| S9 | Thread-Index and Outlook Message-ID encode 2024 and 2025 | CONFIRMED, low | Decoded: container Thread-Index = 27 Nov 2024; supplier Thread-Index = Dec 2024; container Message-ID FILETIME = 6 Dec 2025. For 8 Dec 2026 the high dword is 0x01DD86F2. | D5 |
| S10 | Postfix Message-ID form | PARTLY, low | `<4dQBz81TmLz7wPq@mta2.trivanto-mail.com>` matches neither Postfix (`<YYYYMMDDHHMMSS.queueid@host>`) nor JavaMail (`<n.n.millis.JavaMail.user@host>`). Bulk tools write their own ids, so make it one real form. | D5 |
| S11 | JavaMail boundary next to `X-Mailer: Microsoft Outlook 16.0` (container) | CONFIRMED, medium | A boundary no Outlook writes. Either use an Outlook `----=_NextPart_000_...` boundary, or keep the mix and key it as `sending_software` (a kit that forges the X-Mailer). Also JavaMail uses 13-digit milliseconds, our boundaries have 10. | D5 |
| S12 | m1 genuine messages carry no Authentication-Results | CONFIRMED, medium | membership m1 is cut after X-Forefront. The comparison with the spoof stops at "it was signed". Same note from tier2. | D6 |
| S13 | Message trace `clicked` | CONFIRMED, low | EXO message trace has no click data. Rename to "Safe Links clicks" (UrlClickEvents). | D7 |
| S14 | Proxy has no action column; WHOIS registrant on `_spf` labels; 312 recipients in a 220-staff org; build 15.20.8293; Entra `app` and `eventType` values | PARTLY, low | All true or plausible; cosmetic. Bundle in D7. | D7 |
| S15 | Chrome/Edge 159 in Dec 2026 | REJECTED as a defect (keep) | Chrome moved to a two-week cycle from M153 (stable 8 Sep 2026). That puts M159 at about 1 Dec 2026, so 159 is right on 8 Dec. Tier-3's "about 156" assumes the old four-week cycle. | none |

### Tier-2

| # | Finding | Status | Reason | Fix id |
|---|---|---|---|---|
| T2-1 | URL tool pre-lists URLs found only later (C2, /session) | CONFIRMED, high | `collect.ts` urlToolEntries appends every `tools.urls` entry as "From the ticket / other evidence". Seen in container (C2 gate), voicemail (C2), recruiter (`/session`), delivery (`/fee`), sso. The same URLs also appear in the `block_url` target chips. This leaks the pivot. | G3 |
| T2-2 | Target values left over from parsing | CONFIRMED, medium | `ek-lindenau.ch@alpinefintechforum.ch` (EMAIL_RE starts after the `=` of the VERP Return-Path) and `anna berg <anna.berg@lindqvist-medical.se>`. Also voicemail offers `SYSTEM` as an account and `spf.helvenmail.ch` / `_spf.sendrift.net` / `spf.protection.outlook.com` as block domains. | G4 |
| T2-3 | Duplicate scope entries (`t.salmi` and `t.salmi@pakkasranta.com`) | CONFIRMED, high | scopeCandidates merges raw `user` fields from the IdP (short) and the proxy (UPN). The key names one form, so the other form is graded wrong. This cost tier2 points on shared-file. | G4 |
| T2-4 | Message trace 31 recipients against 3 mail-search rows (membership) | CONFIRMED, medium | A real search returns every row or says "3 of 31 shown". | D8 |
| T2-5 | Fintech SPF hard-fail | CONFIRMED as intended | Key `spfAuthorizes: false`, stamp `spf=fail`, decoy h4 explains it. Add the "DMARC passes on aligned DKIM" sentence to the summary so the debrief says it outright. | K6 |
| T2-6 | No EDR or proxy in container to check "he did not open it" | CONFIRMED, medium | Verifying the user's claim is the Tier-2 habit. Add endpoint rows for his host. | C (container) |
| T2-7 | shared-file: the lure mail's headers are not in the case | PARTLY, medium | A web case by design, but "partner mailbox compromised" rests on a Message-ID server name. Add the lure as an openable message in Mail search. | C (shared-file) |
| T2-8 | Proxy 302 rows lack Location; no org-wide click query; Okta session ids short; "his FortiGate log" contains m.korhonen | PARTLY, low | Location: covered by D9. Okta ids: lengthen to the 25-character form. Brief wording: "the FortiGate web log". | D9, D7 |
| T2-9 | voicemail: `SA|SL` but no Safe Links hop in the proxy | PARTLY, low | Possible with API-only Safe Links (no rewrite). Either show the wrapped hop or add one header detail that rewriting is off. | D7 |

### Tier-3

| # | Finding | Status | Reason | Fix id |
|---|---|---|---|---|
| T3-1 | "Scary ticket plus clean artifact = legitimate" | PARTLY, high | True for both legitimate expert cases (staff-sign-in-address, bank-device-text). recruiter-message-link is malicious with a clean artifact, but its ticket pastes the look-alike link, so the pattern still holds in practice. | Level plan |
| T3-2 | "Malicious = a second victim in the proxy" | PARTLY, medium | A second user also appears in spam (ergonomic) and legitimate (staff-sign-in) cases, so it does not predict the verdict. But "one colleague loaded the page and sent nothing" repeats as a template in sso, network, recruiter and delivery. That is a variety defect. | Level plan |
| T3-3 | corporate-card-alert-text: no endpoint row; "hosts" definition | CONFIRMED, high | The key summary says the stolen trusted-browser token "points at her laptop (an infostealer takes both)" and asks to have it checked. But scope hosts is `[]`, and picking IB-NB-0217 cost 7.5. The case punishes its own conclusion. | K3, G5 |
| T3-4 | bank-device-text has no scope step | CONFIRMED, low | scopeCandidates reads only sign-in, proxy and EDR rows; this case has records only, so the step and the account targets vanish at expert. | G4 |
| T3-5 | No "credentials submitted" label | CONFIRMED, high | Today POST rows are keyed as `form_offsite` (network e2, shared-file e2) or `credential_request` (recruiter e2, delivery e4/e5). The same evidence gets different labels. | G6 |
| T3-6 | Request size, Location and Referer kept in the proxy `category` field | CONFIRMED, medium | 7 rows in 5 cases (delivery, network, recruiter, shared-file, staff-sign-in). | D9 |
| T3-7 | BNetzA caller-ID rule | CONFIRMED (teaching gap) | Since 1 Dec 2022, German carriers must not display a German number on calls from foreign networks (mobile roaming excepted). A spoofed +49 69 display therefore implies a domestic route without screening. The key says "caller ID can be set by the caller" without this nuance. | K7 |
| T3-8 | Chrome 159 about three releases ahead | REJECTED | See S15. The specialist is right. | none |
| T3-9 | Bank audit success at 14:15:29 before the OTP POST at 14:15:31; the 3 Dec password POST is missing | CONFIRMED, low | Checked in the case file. | D10 |
| T3-10 | delivery: fake tracking number is a two-digit swap of the real one | CONFIRMED, medium | A mass smisher does not know the shipment number. Use an unrelated number, or make a data leak part of the story. | D10 |
| T3-11 | bank-device-text: a careful analyst would ask the user first | PARTLY, low | The verdict stands on the records. Make "contact the user" a valid, unpunished step with a target. | G4, K5 |
| T3-12 | Are "Checked: benign" marks wanted in malicious cases? | CONFIRMED (undefined rule) | They are graded "neutral" and never shown. In SMS thread cases clearing the genuine texts is the reasoning. | G7 |

### Tier-1

| # | Finding | Status | Reason | Fix id |
|---|---|---|---|---|
| T1-1 | Conclusions in sandbox and reputation notes | CONFIRMED, high | Still present: contest-vote "The page never contacts chirpa.net"; Kestrel "voting pages that ask for a messaging-app login code"; membership Arclight "Sends with From domains it is not authorised for"; screenshot notes that say "genuine" (membership, social); courier category "URL shortener (brand-owned)". The gate only checks titles, briefs and spot ids. | G8 |
| T1-2 | Label placement against equivalent spots | CONFIRMED, medium | Keys list too few spots for domain-level indicators. streaming has `new_domain` only on s1, not on the link and button that use the same domain. membership has no `dkim_fail` accept on the From. The UI tester hit both. | K1 |
| T1-3 | Glossary | CONFIRMED, medium | No explanation anywhere for BCL scale, compauth reasons, CAT:SPOOF, SA|SL, AD FS 1200/1203, wa=wsignin1.0, "organisational domain", CIDR maths. | G9 |
| T1-4 | Spam versus legitimate undefined | CONFIRMED, medium | Asked independently by tier1 and newcomer (mobile-plan, ergonomic). | G9 |
| T1-5 | authenticator e4/e5: one session, Safari 26.1 then 26.0 | REJECTED as a defect | That is the AiTM signal: the attacker replays the session from its own device. Keep, and say it in the debrief. | K6 |
| T1-6 | contest-vote: d.okeke is called Tobi | CONFIRMED, low | Directory mismatch. | D10 |

### Newcomer

| # | Finding | Status | Reason | Fix id |
|---|---|---|---|---|
| N1 | "New domain = malicious" shortcut | CONFIRMED, high | 17 of 19 malicious cases use a domain registered in Nov or Dec 2026. The exceptions are container (old compromised domain) and corporate-card (no attacker domain). Only 1 of 8 non-malicious cases has a new domain (staff-sign-in-address, expert). At beginner and intermediate the rule is 100% reliable. | Level plan |
| N2 | staff-portal-login ticket states the outcome | CONFIRMED, medium | arrivedFrom: "logged an HTTP POST with a password field ... to formrelay-sync.xyz". The learner should find the POST in a proxy row. | C (staff-portal) |
| N3 | "Did they submit?" not answerable | PARTLY | Proxy rows already show GET-only versus POST, but no tool says that POSTs are logged. A one-line note on the proxy tool fixes it. | G9 |
| N4 | courier-tracking-text has no Veltra help record of its own | CONFIRMED, low | The case leans on what parcel-address-text taught. | C (courier) |

### UI tester

| # | Finding | Status | Reason | Fix id |
|---|---|---|---|---|
| U1 | Marks that do not count vanish silently | CONFIRMED, high | Results render only `decoy`, `benign` and cleared-indicator marks. `hit_wrong_type` with nothing left to claim ("this label does not apply"), `duplicate`, and clear marks graded `neutral` or `right_spot` are never shown, and their notes never render. | G1 |
| U2 | Ticked action with no target accepted, then penalised | CONFIRMED, high | Submit is enabled with any verdict; a targeted action with no target earns 0. Scope picks are not offered as defaults. | G2 |
| U3 | Correct labels graded wrong (mass-mailing row, sending software) | CONFIRMED, high | streaming: no `mass_recipients` in the key, so a mail row flagged as mass mailing (118 recipients) shows "This part is normal for this sender". authenticator (212 recipients) has the same gap. voicemail: `sending_software` sits on h7 (an HTTP POST from a cloud IP) and `brand_inconsistency` on h5 (`User-Agent: Roundcube Webmail`). The labels are swapped in substance. | K1, K2 |
| U4 | Only one cell of a row is clickable | CONFIRMED, medium | `ToolsPanel.tsx` RowsTool: in the table layout only `j === 0` is wrapped in the spot. The "Click a row" hint is false there. | G10 |
| U5 | Benign reasons message-centric, single choice; no "You checked" lines | CONFIRMED, medium | CLEAR_REASONS has 6 reasons and one per spot. The debrief shows each key clear but not which spot the learner used (`foundOn` is not rendered). Keys already use `real_infrastructure` for sign-in rows, which reads oddly. | G7 |
| U6 | Help does not fade by level | CONFIRMED, medium | AUTH_FIELDS help, the label picker and the action list (filtered by channel only) are the same at every level. The sendingIp help cites CIP in X-Forefront even on Postfix cases. | G9 |
| U7 | Wide tables cut at 1024 px; ligature `<s⇒`; toast shifts layout; page chrome polish | PARTLY, low | Plausible from the screenshots; not re-checked in a browser by me. Route to soc-ux-ui-reviewer. | G10 |
| U8 | staff-sign-in-address Records hand over the change steps | PARTLY, medium | Realistic records, but they spell out the answer. Gate them behind a search term (domain or change number). | C (staff-sign-in) |

### Duplicates merged

- "URL tool leaks later URLs" (tier2) and "URLs pre-listed as targets": G3.
- "m1 has no stamp" (specialist, tier2): D6.
- "dkimValid is a guess at advanced" (specialist, tier1): W2.
- "Spam definition" (tier1, newcomer): G9.
- "Clears in malicious cases" (tier3) and "You checked lines" (UI): G7.
- "Label placement" (tier1) and "correct labels graded wrong" (UI): K1.
- "Verdict decidable from ticket and artifact" (all five testers): the level plan in section 4.

---

## 3. Fix list

Order inside each wave is by learning impact. After every wave: the gate, `npx tsc --noEmit`, `npx vitest run src/lib/phishing`, then a lead re-review.

### Wave A: grader, keys and form (no new content)

**G1. Show every mark on the results page.** `src/components/phishing/PhishInvestigation.tsx` (results, about line 591), `src/lib/phishing/grade.ts`.
- Rename "Marks that were wrong" to "Your other marks". List every flag that is not `hit` or `bonus`, with its note: wrong label on the right spot (and the better label), label that does not apply, duplicate, decoy, benign.
- List every "Checked: benign" mark with its outcome (right, right spot but other reason, proves nothing here, was an indicator).
- Render the `note` of `hit_wrong_type`.

**G2. Targets cannot be left empty.** `PhishInvestigation.tsx` (actions block, about lines 224-247).
- A ticked action that takes a target shows "Choose a target" inline.
- "Close the case" stays disabled until every ticked targeted action has at least one target.
- Pre-select targets that match the learner's own scope picks (host, account).

**G3. The URLs tool and the target chips list only what the learner has found.** `src/lib/phishing/collect.ts` (urlToolEntries, targetCandidates), `src/components/phishing/ToolsPanel.tsx`.
- A `tools.urls` entry that is not in the artifact or the ticket appears only after the tool that holds it was opened: attachment detonation, proxy, endpoint or mail search.
- Better: add a "Submit a URL" box to the sandbox. Entries are found by exact URL, and an unknown URL answers "no data for this URL".
- Same rule for `targetCandidates` URLs and hosts.
- Gate G13: fail when a "From the ticket / other evidence" URL is not in the brief or arrivedFrom and no row of an opened tool contains it.

**G4. Clean the scope and target candidates.** `collect.ts` (scopeCandidates, targetCandidates, EMAIL_RE), `grade.ts` (normTarget).
- Accounts: canonical UPN. When a raw user has no `@`, add the org domain (`c.org.domain`). The grader also normalises both forms, so `a.fauvel` equals `a.fauvel@fondation-aubrelle.org`.
- Addresses: parse header values with display names and VERP properly. Drop any address whose local part ends at a `=` split. Drop the display name.
- Drop `SYSTEM` and other service principals from accounts. Drop `_spf.*`, `spf.*` and `*.protection.outlook.com` include targets from block domains.
- Accounts and hosts also come from `businessRecords` fields (primary user, device, requester), so bank-device-text gets a scope step and `contact_actor_user` gets a target.

**G5. Scope definitions and scope for non-malicious verdicts.** `grade.ts` SCOPE_KINDS and the scope grading.
- `hosts`: "Devices the attack ran on, saved files to, or stole data from."
- `accounts`: "Accounts that gave something away, or that someone else used."
- When the learner's verdict is legitimate or spam, collapse the scope step ("Nothing to scope for a message that is not an attack"). When the key's verdict is not malicious, grade scope as full marks if the learner's verdict is not malicious either.
- This removes the recipients contradiction that cost tier1 and tier3 points on wallet-sign-in-notice.

**G6. Add an aftermath label "credentials_submitted".** `src/lib/phishing/types.ts` INDICATOR_TYPES (family Aftermath).
- Label: "The user sent a password, code or card data". Help: "A POST from the user's browser to the page's form, or a record that the data arrived."
- Re-key the POST rows: network e2, shared-file e2, recruiter e2, delivery e4/e5, sso e2, and any future POST row.
- Accept `form_offsite` and `credential_request` on those rows.

**G7. "Checked: benign" in every case.** `grade.ts` (clear grading), `types.ts` CLEAR_REASONS, `PhishInvestigation.tsx`.
- In malicious cases, a right clear on a key decoy earns a bonus (1 point each, up to 2).
- Allow two reasons per mark.
- Add row reasons: "Matches the user's usual device, network and time" and "An approved change or request explains it".
- Show "You checked: <spot>" under each key clear in the debrief.

**K1. Indicator spots cover every place the evidence sits.** `src/lib/phishing/keys/*.ts`.
- Rule: a domain-level indicator (`new_domain`, `lookalike_domain`, `bad_reputation`) lists every spot where that registrable domain appears: From, Reply-To, link, button, address bar, mail row, proxy row.
- Add `mass_recipients` (bonus) wherever the trace shows more than about 20 recipients: streaming-payment-update and authenticator-reregistration.
- Add accepts: membership From accepts `dkim_fail`; contest-vote s8 accepts `unusual_request`.
- Gate G14: for every malicious key, every spot whose text contains a registrable domain that a required action targets must be an indicator spot or a decoy.

**K2. Fix the swapped or narrow labels.**
- voicemail: h5 (`User-Agent: Roundcube Webmail/1.6.9`) becomes `sending_software`, accepting `brand_inconsistency`. h7 (HTTP POST from 203.0.113.104) becomes `odd_timing` (odd location), accepting `sending_software`.
- container h7: accept `odd_timing`.
- voicemail `payload_ran`: all chain rows (e6, e8, e14, e15 and the beacon rows e3, e11, e12, e13). Accept `bad_reputation` on the C2 rows.
- sso: `account_misused` (bonus) on e7, e8, e9 and e10. `aitm_proxy` also on proxy rows e2, e3 and e16.
- network e4 (lure mail row from workvine-inbox.com): `lookalike_domain` / `new_domain` spots.

**K3. corporate-card-alert-text: make the host call provable and scored.** Case and key.
- Add `endpointEvents` for IB-NB-0217: a browser credential-store read by an unsigned process from the user profile and an outbound connection. These must be real EDR record types, checked by soc-t3-forensic-verifier.
- Key: scope hosts `["IB-NB-0217"]`; required `isolate_host` with that target; `payload_ran` on the new rows.

**K4. Review the required actions that testers missed for a reason.**
- mobile-plan-text: `report_carrier` becomes accepted, not required. The required set is `notify_user` (tell her to reply STOP and ignore) plus `mark_spam`. Reason: the sender is a real carrier's own short code.
- contract-signature-request: `verify_out_of_band` becomes accepted, not required. Her scheduled call is that verification.

**K5. bank-device-text.** `contact_actor_user` (target f.weidinger) accepted, never wrong. Add one debrief sentence: "Ask her whether she opened the app on the new phone at about 08:41."

**K6. Debrief sentences.**
- fintech: "SPF fails because the organiser never added its provider to SPF; DMARC passes on the aligned DKIM signature."
- authenticator: "Same session id, new device: that is the stolen session being replayed."
- sso: name the pivot values that join the rows (e6 client IP = A record of the phishing domain; session id e10 = e7).

**K7. corporate-card: caller-ID sentence.** Replace "caller ID can be set by the caller" with: "Caller ID can be forged. In Germany, carriers must suppress a German number on calls that arrive from foreign networks (Bundesnetzagentur, since 1 December 2022), so a German number on screen points to a domestic route that did not screen it. It still proves nothing about who called."

**W1. Worksheet alignment fields mean one thing.** `grade.ts` AUTH_FIELDS, `types.ts` AuthKey, every key.
- Rename to "SPF passes and aligns with From (counts for DMARC)" and "DKIM passes and aligns with From (counts for DMARC)" (RFC 9989: only authenticated identifiers count).
- fintech `spfAligned` becomes `false`. Re-check every key: true only when the result passes and the domains align.

**W2. DKIM verification at advanced and expert.** `ToolsPanel.tsx` Headers tool, `types.ts` EmailArtifact.
- Add a "Verify signatures" action. Per DKIM-Signature it prints what a verifier prints: `d=`, `s=`, the key it fetched, "body hash matched" or "body hash did not verify", "signature verified" or "failed".
- Data: `dkimResults?: { d: string; s: string; result: "pass" | "fail"; reason?: string }[]` on the email artifact, filled per case.
- dkimValid help: "Run Verify signatures in Headers, or read our gateway's dkim= result where it is shown."
- This also enables a legitimate expert case with a broken DKIM body hash (a footer-adding relay).

**W3. Teach the real EXO stamp.** AUTH_FIELDS dkimValid help, `scripts/phish-playpack.ts` README text.
- "Our stamp is the Authentication-Results directly above our MX's Received line. Exchange Online writes no authserv-id, and its Received-SPF names receiver=protection.outlook.com. A gateway that writes an authserv-id (Postfix with OpenDMARC, Google) shows its own host name."
- Drop "and its ARC set" for EXO.

### Wave B: data realism (case files only)

- **D1** `cases/mailbox-storage-notice.ts` stamp: `dmarc=bestguesspass action=none`, `compauth=pass reason=109`. The key's `dmarcResult` stays "none" (DMARC not applied); W3 help explains that EXO prints bestguesspass for it.
- **D2** `cases/ergonomic-chair-sale.ts`: t.wagenknecht's clicks after 10:11:37 CET; his own click token (`u=` and the click path) different from f.brenner's.
- **D3** `cases/container-booking-reply.ts`: "Friday, 16 October 2026" in both quote lines.
- **D4** October and September rows: label them CEST (UTC+2) per row, or store UTC. container e2/e3, fintech e3, supplier (8 Oct row), wallet-sign-in (22 Sep row). Gate G15: a row dated between the last Sunday of March and the last Sunday of October may not sit under a winter-time label.
- **D5** Sending-software fingerprints:
  - container: Thread-Index and Message-ID FILETIMEs for 16 Oct and 8 Dec 2026; Thread-Index length 32 bytes for the second reply; Outlook `----=_NextPart_000_...` boundary, or keep JavaMail and key it under K2.
  - supplier: Thread-Index start 7 Dec 2026.
  - membership: one real Message-ID form; 13-digit JavaMail boundary.
  - All EXO cases: a 2026 transport build in place of 15.20.8293.22.
- **D6** Genuine prior messages (membership m1, supplier m1, every `messages[]` entry) carry our full stamp, and their envelope domain's SPF is in the DNS tool.
- **D7** Small realism:
  - trace "clicked" relabelled "Safe Links clicks";
  - no WHOIS registrant on `_spf` labels;
  - 312 recipients reduced below staff size;
  - Entra rows: app "Microsoft Office", resource "Office 365 Exchange Online", interactive flag;
  - Okta session ids at the 25-character form;
  - sso brief "the FortiGate web log".
- **D8** `cases/membership-renewal-hold.ts`: mail search shows "3 of 31 rows" with a note on how to widen, or all rows.
- **D9** Proxy rows get their own columns: `requestBytes`, `location`, `referer`, `action` (allowed or blocked). Move the 7 category strings into them. `types.ts` proxyLogs, `ToolsPanel.tsx` ProxyTool, debriefs that cite bytes.
- **D10** Small story fixes:
  - corporate-card: bank success after the OTP POST, and add the 3 Dec password POST row;
  - delivery: an unrelated fake tracking number, and show the `/done` page (3-D Secure code request);
  - contest-vote: the directory name matches d.okeke.
- **D11** Domain lookup shows explicit answers for missing records: `_dmarc.<domain>: no TXT record (NXDOMAIN)`. The DNS query tool already prints this; the lookup card does not.

### Wave C: gate and guidance

- **G8** Gate: tool narration words. `scripts/validate-phishing.ts`. Scan screenshotNote, httpRequests note, reputation note, categories, attachment details, business record values. Flag, as a warning to review: genuine, real (as adjective), never, not authorised, brand-owned, attacker, fake, legitimate, look-alike, typo, "one letter". Then clean the hits listed in T1-1.
- **G9** Guidance that fades by level. `PhishInvestigation.tsx`, `ToolsPanel.tsx`, `grade.ts` AUTH_FIELDS (split help into `helpFull` and `helpShort`).
  - Beginner and intermediate: hover glossary on header tokens (BCL with its 0-9 scale, compauth reasons, CAT, SFV, SA|SL, AD FS 1200/1203, wsignin1.0). Worksheet help per field, matched to the case's mail platform (no CIP line on Postfix cases). A verdict legend: "Spam: real sender, bulk, the user never agreed to it, no attempt to steal or harm." A proxy note: "Form submissions are logged as POST rows."
  - Advanced: short help, no glossary.
  - Expert: field names only.
  - Actions by level: beginner shows the channel's actions grouped into "Contain", "Clean up" and "Tell people", with no targets. Advanced and expert keep the full list.
- **G10** Whole row clickable with a hover state in every RowsTool layout; key columns first; wrap long values; "Full screen" for Endpoint and Proxy as Headers has. Route U7 polish items to soc-ux-ui-reviewer.

### Wave D and E: level rework and new cases

See section 4. Every reworked or new case goes through soc-phishing-case-designer, domain checks in CASE-DESIGN.md, the gate and a lead review card before it is shown.

---

## 4. Level separation: design and case plan

### Root cause

- Every malicious case except two is built on the attacker's own fresh infrastructure, and that infrastructure is visible on the artifact or in the ticket: the From domain, the hover target, the address bar, the pasted link, a Reply-To shown in the reading pane.
- Every non-malicious case is built as "frightening but genuine".
- So at every level the verdict reduces to one question: "does the artifact show a foreign or new domain?" The tools then only add worksheet, scope, targets and clears.
- Two leaks make it worse: tickets that narrate the outcome, and a URL tool that pre-lists URLs the learner has not found yet.

### Target per level, and how we measure it

In round 3, each submission gets a new field `preToolVerdict` with a confidence (low, medium, high), filled after the ticket and artifact and before any tool. Targets for malicious and non-malicious cases together:

| Level | Share of high-confidence right verdicts before tools |
|---|---|
| Beginner | 80% or more (the artifact teaches) |
| Intermediate | 50% or less |
| Advanced | 30% or less |
| Expert | 15% or less, and no single pattern (domain age, ticket tone, second user) predicts the verdict in more than 60% of expert cases |

### Rules per level (for the designer brief)

- **Beginner.** The decisive cues are on the artifact. Add a legitimate case at beginner (there is none), and at least one malicious beginner case on an old compromised domain, so `new_domain` is not the whole lesson.
- **Intermediate.** At least one decisive fact exists only in a tool: hover-only URLs go through a neutral redirector or tracker, or WHOIS/DNS ownership, or the stamp, or a record. At most one loud artifact cue, and it must be one that genuine mail also shows. One legitimate case uses a new, brand-owned secondary domain.
- **Advanced.** The artifact passes a careful read: right sender domain or a plausible one, no link-text mismatch, Reply-To only in headers. The verdict comes from one tool: Received chain, DKIM verification, WHOIS ownership, URL chain, a record or a log. Each malicious advanced case has a legitimate twin that looks the same.
- **Expert.** The artifact and the ticket are neutral (the user's own words only, no pasted look-alike, no outcome). The verdict needs a join of two sources on a shared value: IP, token, session id, hash or time. Patterns rotate: some expert malicious cases have no second user and old domains, some legitimate ones have new domains and second users.

### Case-by-case plan (27 cases)

| Case | Level now | Decisive cue now | Plan | Level after |
|---|---|---|---|---|
| mailbox-storage-notice | B | Artifact (href) | Keep. D1. | B |
| parcel-address-text | B | Artifact | Keep. | B |
| staff-portal-login | B | Ticket narrates the POST | arrivedFrom stops at the URL filtering log; the POST moves to a proxy row. | B |
| ceo-quick-task | B | Artifact | Keep. | B |
| streaming-payment-update | B | Artifact | Keep. K1. | B |
| social-page-notice | B | Artifact (cirlo, new domain) | Re-host the lure on an old compromised hotel-supplier domain (registered years ago), linking to a free site-builder page. Cues stay on the artifact (spelling, link mismatch); `new_domain` no longer applies. Breaks N1. | B |
| mobile-plan-text | B | Artifact + record | Keep. K4, verdict legend. | B |
| NEW beginner legitimate (email) | | | A genuine internal or vendor notice with scary words ("action required", deadline). Clears: internal sender with aligned auth, the link to our own portal, a matching change notice in mail search. | B |
| ergonomic-chair-sale | I | Footer "public company directory" | Remove that footer line. Consent is then decided by a record (no customer or newsletter record in CRM) plus BCL and the role-mailbox pattern in mail search. | I |
| authenticator-reregistration | I | Artifact (look-alike, QR) | Send the lure from a compromised mailbox of the hospital's real IT outsourcing partner (old domain, auth passes). The QR target's ownership (WHOIS, age) and the sign-ins decide. | I (or A if the sign-in scope stays required) |
| courier-tracking-text | I | Tool (PO record) | Keep. Remove "brand-owned" from the category; add its own help-centre record (N4). | I |
| wallet-activity-review | I | Artifact (link mismatch, look-alike) | Remove the link-text mismatch. Use a brand-style secondary domain (for example paylio-alerts.com) that a real brand could own. WHOIS registrant and age decide. Pair it with the new intermediate legitimate twin below. | I |
| NEW intermediate legitimate (email) | | | A brand's genuine new campaign domain, registered three weeks ago, registrant = the brand, same name servers, DKIM aligned to the main domain. Teaches that new is not bad. | I |
| contest-vote-text | I | Artifact ("send me the code") + ticket (unsolicited code) | Drop "send me the code" from the SMS and the code line from the ticket. The page itself asks for the messaging-app code: an observed request in the URL tool, with no narration. The directory record shows Hannah's real number. | I |
| membership-renewal-hold | I | Artifact hover + stamp | Links go through a generic ESP click tracker (ambiguous: real brands use them). The URL tool reveals the final host; the stamp and the m1 receipt decide. | I |
| network-message-page | A | Artifact (pages.boxlane.net) | Move to intermediate: a trusted host plus a form action off-site is a URL-tool fact. Keep the rest. | I |
| container-booking-reply | A | Artifact (unrelated sender under Marta's name) | Send from Marta's real address via the partner's own Postfix server (compromised mailbox). The Received chain (ESMTPSA from a residential proxy) and the attachment decide. Add endpoint rows for his host (T2-6). Safety-filter risk: see Tal's decisions. | A |
| voicemail-notification | A | Artifact (external sender for an internal service) | The organisation's real voicemail comes from its cloud UC vendor's domain: add genuine twin notifications in mail search. The lure copies the vendor's display name from a compromised real-estate mailbox. Comparing it with the twin is the decision. K2. | A |
| sso-session-page | A | Artifact (punycode) | A plausible non-punycode IdP-style domain (for example login.pakkasranta-id.com) mirrors the legitimate staff-sign-in-address. WHOIS (not ours, new, other name servers) and the Okta row (MFA from the phishing server's IP) decide. | A |
| supplier-remittance-update | A | Artifact (Reply-To shown, phone digit) | Reply-To is shown only in headers, or in a Reply preview as in a real client (UI change in `ArtifactViews.tsx`). Keep the phone digit as an expert-grade detail. Headers, WHOIS and ERP decide. | A |
| shared-file-viewer | A | Artifact (boxlane-share.com) | Host the fake viewer on the asset manager's own compromised old website, with a valid certificate. Page source (the window is drawn by the page), the form action and the proxy POST decide. Breaks N1. | A |
| fintech-forum-programme | A | Tool | Keep. W1, K6. | A |
| contract-signature-request | A | Tool | Keep. K4. | A |
| wallet-sign-in-notice | A | Tool | Keep. G5. | A |
| corporate-card-alert-text | E | Artifact and ticket ("read him the code") | Rework as the malicious twin of bank-device-text. The ticket says: "a code I did not ask for, and a missed call from the bank's number; is our account OK?" The thread holds only genuine bank texts. The bank audit (her trusted-browser token from a foreign hosting IP), the proxy (she was in the ERP) and the new endpoint rows (K3) decide. | E |
| recruiter-message-link | E | Ticket (pasted look-alike link) | The user does not paste the link. The link is found only in her proxy rows. The pivot: Workvine's sign-in notice IP = the Entra 50074 IP. | E |
| delivery-update-thread | E | Artifact (vltr-post.com versus vltr.post) | The 09:37 text uses an open redirect on the brand's own domain with an encoded target. The URL chain, the proxy (m.zajc POSTs) and the card platform decide. D10. | E |
| staff-sign-in-address | E | Tool | Keep. Records answer only a search by domain or change number (U8). Its malicious twin is the reworked sso-session-page. | E |
| bank-device-text | E | Tool | Keep. G4, K5. | E |
| NEW expert malicious (web/email): device-code sign-in | | | The artifact is a genuine-looking meeting invite that points only at the work suite's real device sign-in page with a code. Only the sign-in log shows it: `deviceCode` protocol, a foreign IP, a token for the user. Modelled on Microsoft Threat Intelligence's Storm-2372 device-code campaign (Feb 2025). No look-alike domain exists anywhere. | E |
| NEW expert legitimate (email): ARC-sealed list forward | | | A genuine message relayed by an industry mailing list: DMARC fails after the list rewrote the body, `compauth=pass reason=130` via a trusted ARC sealer. The learner must read the ARC chain and the verification output (W2). | E |

After the plan: beginner 8 (6 malicious, 1 spam, 1 legitimate), intermediate 8 (5 malicious, 2 legitimate, 1 spam), advanced 8 (5 malicious, 3 legitimate), expert 7 (4 malicious, 3 legitimate). That is 27 cases plus 4 new ones. Counts are for planning only and never shown to learners.

### Blocked by the safety filter (Tal's decision, not planned around)

Designers were stopped on:
- a planted Authentication-Results trap (the `forged_auth_stamp` label exists with no case);
- a fake quarantine notice;
- a vendor notice lure;
- a compromised e-signature;
- VEC with no Reply-To;
- a look-alike thread;
- payroll diversion.

The plan above uses none of them. The container rework (a thread reply from the partner's real address) sits close to "look-alike thread" and may be stopped too. If so, it stays as it is now.

---

## 5. Gate additions (summary)

| Gate | Checks |
|---|---|
| G13 | URLs listed in the URLs tool or as targets are discoverable at that point |
| G14 | Every spot that carries a targeted malicious domain is an indicator or a decoy |
| G15 | No summer-time row under a winter-time label (EU, NZ and other zones by rule) |
| G16 (from G8) | Narration words in tool data (warning list, reviewed by the lead) |
| G17 | Weekday in quoted `Sent:` lines and Date headers matches the date |
| G18 | FILETIME in Outlook Message-ID and Thread-Index within 60 days of the message date |
| G19 | A click row (proxy) for a user is not earlier than that user's delivery row |
