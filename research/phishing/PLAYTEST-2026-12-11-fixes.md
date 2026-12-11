# Phishing playtest 2026-12-11: fix list

Owner: soc-phishing-lead. For soc-phishing-case-designer and whoever builds the page changes.
Branch `feat/phishing-investigation` (C:/dev/soc-phishing), local only, never push.
Tal's summary and the reasoning are in `research/phishing/PLAYTEST-2026-12-11-he.md`. Items marked **[Tal]** waited for his decision (section 6 of that report).

**Tal's decisions, 2026-12-11 (each time the recommended option):**
1. Authentication-Results: **option B**. The stamps (AR, ARC-AR, Received-SPF) show at Beginner and Intermediate and are hidden at Advanced and Expert. Expert gets a planted fake Authentication-Results trap. Built in **W2-1**.
2. "Cleared evidence": **yes**. A right legitimate or spam verdict with no cleared spot is a guess (half). Built in W1-3.
3. The worksheet counts as evidence only when authentication decides the case: **yes**, `authDecisive`. Built in W1-3.
4. Level moves and the Expert rebuild: **approved**, including the Scope step (W2-5) and actions with a target (W2-4). Level moves land in Wave 3, the Expert rebuild in Wave 4.
5. XP: **yes**, first attempt only, computed on the server. Built with W1-8 (`progress.ts` first) plus a server route; scheduled with Wave 2.

**Wave 1 status (2026-12-11, soc-phishing-lead):** W1-1, W1-2, W1-3, W1-4 (dkimValid worded for option B), W1-5, W1-6 and W1-7 built on the branch. W1-8, W1-9 (except G1, built with W1-1) and W1-10 are open.
**Wave 1 closed and Wave 2 built (2026-12-11, soc-phishing-lead, local only):** W1-8, W1-9 (G2 to G11, plus G12 domain registry), W1-10 and every Wave 2 item (W2-1 to W2-7) are built as code and data model. Case content was not changed: what the 23 cases still owe is listed by the gate as PENDING (Wave 3 and Wave 4). `PHISH_GATE_STRICT=1` turns every PENDING into a FAIL and is the acceptance bar for Waves 3 and 4. XP needs migration `0156_phishing_progress_xp.sql` (written, tested in PGlite, NOT applied to any database). Wave 3 and Wave 4 briefs: `research/phishing/WAVE3-BRIEF.md`.

After every wave: `npx tsx scripts/validate-phishing.ts`, `npx tsc --noEmit`, `npx vitest run src/lib/phishing src/app/api/phishing`, `node scripts/test-phishing-xp-db.mjs`, and a browser check.

## Wave 1: grader, leak, UI (code only, no case content)

**W1-1. Move `skills` to the key.**
- Files: `src/lib/phishing/types.ts` (remove `PhishCase.skills`, add `PhishKey.skills`), every `cases/*.ts` and `keys/*.ts`, `grade.ts` (return `skills` in `PhishGradeResult`), `src/components/phishing/PhishInvestigation.tsx` (Debrief reads `r.skills`).
- Gate: fail if any case object has a `skills` key.

**W1-2. One flag = one indicator.** File: `src/lib/phishing/grade.ts`.
- A flag claims only the indicator on that spot whose `type` matches (or is in the new `KeyIndicator.accept?: IndicatorType[]`).
- If no indicator on the spot matches, the flag claims ONE unfound required indicator on that spot at half credit.
- Allow up to 3 labels per spot. The submission becomes `flags: { spot, type }[]` with repeated spots allowed, max 3 per spot. Update the zod schema in `src/app/api/phishing/[id]/grade/route.ts`, and the picker and Findings list in `PhishInvestigation.tsx`.
- `PhishGradeResult.indicators[].foundOn: string | null` = the spot the learner actually flagged.
  - The `marks` memo shows "hit" only on `foundOn`.
  - Missed indicators keep the first-spot rule.
- Penalties: benign flag -3, decoy -5. Or multiply indicator points by precision (hits / all flags). Target: a spray of every spot with one label scores below the no-flag guess (38).
- Fix the stale header comment ("Indicators 40").
- Tests in `src/lib/phishing/grade.test.ts`:
  - spray of all spots < 38;
  - for every case, a min-flag set below the required count does not reach full indicator points;
  - a learner who flags only the button does not get the text link marked found.

**W1-3. Evidence rule tightening** **[Tal 2, 3: decided yes, built]**. File: `grade.ts`.
- New `PhishKey.clears?: { spots: string[]; reason: ClearReason; explain: string }[]` for legitimate and spam keys.
  - Example reasons: brand_owned_domain, aligned_auth, known_thread, expected_by_user, consented_sender, real_infrastructure.
- The learner marks a spot as "Checked: benign" with a reason.
- A right non-malicious verdict with no clear hit counts as a guess (half).
- The worksheet counts as citation only when `key.authDecisive === true`. Set it true for membership-renewal-hold and fintech-forum-programme.

**W1-4. Worksheet definitions.** Files: `grade.ts` (AUTH_FIELDS), `types.ts` (AuthKey), the route schema, `PhishInvestigation.tsx`.
- **sendingIp:** "Connecting IP: the `from` IP of the Received header added by our own MX (read bottom-up; equals CIP in X-Forefront-Antispam-Report)."
- **Alignment:** "Same organisational domain as the From domain (relaxed, the default); exact match if aspf=s / adkim=s. Only a passing result counts for DMARC."
- **dkimDomain:** "d= of the DKIM-Signature (not ARC-Message-Signature); if several, the one that passes and aligns."
- **DMARC:** replace `dmarcPass: boolean` with `dmarcResult: "pass" | "fail" | "none"`. "none" = no record, DMARC not applied (RFC 9989; EOP writes none or bestguesspass). Update the keys:
  - mailbox-storage-notice -> none;
  - streaming-payment-update -> none.
- **dkimValid:** **[Tal 1: option B, built]** One definition for shown and hidden stamps: "DKIM signature verifies (RFC 6376): the signature verifies against the public key at <s=>._domainkey.<d=>. No key or an empty p= means it cannot pass. Where our own gateway's Authentication-Results stamp is shown (our authserv-id, above our MX hop), it records the result as dkim=pass; otherwise prove the key with DNS query." 
- Cite RFC 9989 (DMARC, May 2026, obsoletes 7489) in the worksheet help and in key `explain` texts.

**W1-5. Worksheet beside the tools.** File: `PhishInvestigation.tsx`.
- Render AuthWorksheet as a collapsible drawer under the Tools panel, not only on the Findings tab.
- Click-to-fill: clicking a Received IP, a Return-Path or `d=` in `HeadersTool` (`ToolsPanel.tsx`) offers "Use as ...".

**W1-6. Tools panel fixes.** File: `src/components/phishing/ToolsPanel.tsx`.
- **Proxy table:**
  - add `bytes` and `userAgent` columns (UA truncated, full on expand);
  - add the time zone in the header (new field `PhishTools.proxyTz`);
  - at <640px render rows as cards.
- **URLs:**
  - list every place a URL appears (do not drop duplicate places; edit `collect.ts`);
  - also list `tools.urls` entries that are not in the artifact under "From the ticket / other evidence" (sso lure, container payload, voicemail C2).
- **KV:** use `break-words` for prose (`mono={false}`), not `break-all`.
- **Domain lookup:**
  - show `_dmarc.<domain> TXT: no record` when `dmarc` is absent;
  - show DKIM as `<selector>._domainkey.<domain>`;
  - "1 day" vs "N days".
- Fixed-height panel or sticky tool tabs below `xl`, so switching tools does not jump the scroll.
- Grouped, channel-filtered, searchable label picker, full width, one neutral help line per label (`TypeSelect` in PhishInvestigation.tsx).
- Picker popover must not cover the flagged spot. Flag badge shows its label on hover.

**W1-7. Global "Report a problem" pill.** Offset it on `/phishing` routes, so it does not cover the Look up button, the hover-URL bar or the cards.

**W1-8. List page.** File: `src/app/(app)/phishing/page.tsx`.
- "Start here" on the first beginner case for a new learner.
- "Continue" on the next unplayed case.
- A "Level complete" tick on a level heading. No counts (Tal's rule: no content counts to learners).
- The card shows the FIRST attempt score (the second attempt comes after the debrief).
- Extend `progress.ts` with `first`.

**W1-9. Gate extensions.** File: `scripts/validate-phishing.ts`.
- G1: no `skills` in cases.
- G2: no judging or technique words in any tool text: screenshotNote, finalTitle, httpRequests notes, reputation notes, attachment details and sandbox, messageTrace note. Add to the current list: smuggling, hides, drawn by, styled as, real mailbox, which is why, one letter, brand name, resembles, spoofing, variant of, of record.
- G3: one IP = one ASN and one country across ALL cases. Same for a domain's registration data.
- G4: DKIM blobs:
  - no 16+ char run shared between any `b=`, `bh=` and any DNS `p=`;
  - no 10+ char run repeated inside one blob;
  - `p=` for RSA-2048 is about 392 base64 chars;
  - `b=` about 344.
- G5: ARC: `ARC-Seal`, `ARC-Message-Signature` and `ARC-Authentication-Results` all present for an instance, or none.
- G6: SMS with `device: "ios"` and an alphanumeric `sender`: no `from: "me"` messages.
- G7: proxy rows: `OPTIONS` only if `source` contains `fetch(` or `XMLHttpRequest`. Every row has `userAgent`.
- G8: Let's Encrypt certs with notBefore after 2026-05-27 name a Gen Y intermediate (YR1, YR2, YE1, YE2).
- G9: `folder: "Quarantine"` headers carry no mailbox-store hop (`with HTTPS`) and no `EndToEndLatency`.
- G10: every key `proof` value that quotes a number, host or IP must appear in data the UI renders. Start with proxy bytes and URL intel reachability.
- G11: every `tools.urls` entry is reachable in the URLs tool (after W1-6).

**W1-10. Playtest kit.** Files: `scripts/phish-playpack.ts`, `scripts/phish-playgrade.ts`.
- README policy value `no record` (not `absent`).
- Export only what the page renders (mirror the UI, including reachability).
- Add `skills` nowhere.

## Wave 2: data model after Tal's decisions

**W2-1. Authentication-Results per level** **[Tal 1: decided 2026-12-11, option B]**. Files: `types.ts` (EmailArtifact gets `gatewayStamp?: string`), `HeadersTool`, `grade.ts`.
- Beginner and intermediate: the AR, ARC-AR and Received-SPF lines are present, and the worksheet checks them against DNS.
- Advanced and expert: not present.
- Debrief at every level shows the stamp after grading.
- Expert trap: an attacker-inserted `Authentication-Results` below our MX hop with a foreign authserv-id (RFC 8601 §5).
- (Not chosen) Option A: remove `ARC-Seal`/`ARC-Message-Signature` from wallet-activity-review, contract-signature-request and supplier-remittance-update, and add a clear "you are the gateway" note.

**W2-2. New tools.** `types.ts` PhishTools plus ToolsPanel tabs, each a list of rows with fields and an explicit time zone. Each row is flaggable as an evidence pin (new spot ids `e1..eN`, neutral).
- `signInLog`: IdP rows with time, user, app, eventType, outcome, clientIp, userAgent, sessionId, asn.
- `endpointEvents`: EDR file, process and network rows per host.
- `mailboxSearch`: delivery rows (time, recipient, status, messageId) plus `messages` (earlier thread mails with their own headers, openable).
- `businessRecords`: ERP vendor master, CRM, MDM records as key-value records.
- `messageTrace` keeps delivery rows only. Its `note` is removed.

**W2-3. Labels.** `types.ts` INDICATOR_TYPES.
- Add:
  - `bulk_marketing` ("Bulk marketing signals: BCL, Precedence: bulk, List-Unsubscribe"), counts as evidence for spam;
  - `impersonates_contact` ("Claims to be a known colleague or contact from a new number or address");
  - `sending_software` ("Sent with software or a server the claimed sender does not use");
  - `cloaking` ("Link shows scanners a different page than the victim").
- Rename `mass_recipients` to "Sent to many recipients at once".
- Add a `channels` tag to every type for the picker filter.

**W2-4. Actions catalog by channel, with targets** **[Tal 4: decided 2026-12-11, approved]**. `types.ts` RESPONSE_ACTIONS becomes `{ label, channels, target?: "domain" | "address" | "url" | "account" | "host" | "number" }`. The key lists required actions with their targets.
- New actions:
  - contact_actor_user ("Contact the user who replied or acted");
  - hold_payment ("Hold the payment and freeze the vendor change");
  - notify_partner ("Tell the partner or supplier their mailbox is compromised");
  - revoke_downstream ("Revoke sessions and tokens in connected apps");
  - review_mfa_methods;
  - block_ip;
  - block_number_mdm;
  - report_carrier;
  - call_bank_known_number;
  - user_guidance ("Tell the user never to share codes and to enable the app PIN").
- block_url gets a target choice: exact URL vs whole host (the trusted-host cases punish the whole host).

**W2-5. Scope step (advanced and expert)** **[Tal 4: decided 2026-12-11, approved]**.
- After the verdict, the learner selects affected accounts, hosts and recipients from rows in the tools.
- `PhishKey.scope: { accounts: string[]; hosts: string[]; recipients?: string[] }`.
- Grade 15 points. Rebalance: verdict 20, indicators 30, worksheet 15, scope 15, actions 20 on email. Same idea without the worksheet on SMS and web.

**W2-6. XP** **[Tal 5: decided 2026-12-11]**. XP for a case is credited once, from the first attempt's score, computed on the server (the grade route records the first attempt per user and case; the client cannot replay or raise it). Pairs with W1-8 (`progress.ts` keeps `first`; the card shows the first score).

**W2-7. Expert trap** **[Tal 1: decided 2026-12-11]**. Part of W2-1: at Expert, an attacker-inserted `Authentication-Results` below our MX hop with a foreign authserv-id (RFC 8601 section 5). The worksheet definition already says to trust only our own stamp; the debrief explains why the planted one does not count.

## Wave 3: rewrite all 23 cases, in the same pass as the company replacement

Run this together with Tal's 2026-12-11 decision to replace NexaCorp, GlobalLogis, MedCore, RocketStack and QuantumBank with varied fictional organisations. Each case file is opened once. If the designer already started the company rework, pause it and fold it into this wave.

For every case:
- Strip conclusions from tool text (G2).
- Move non-mail evidence from `messageTrace.note` into the W2-2 tools.
- Briefs at advanced and expert contain only what the user said.
- Re-check every new domain (unregistered, not someone's live site) and record it in CASE-DESIGN.md.
- Move Reply-To out of the client view **[Tal 7]**:
  - `ArtifactViews.tsx` line 88: drop the Reply-To row;
  - add a "Reply" control that shows a compose stub with the reply address;
  - keep `replyToSpot` on that stub.

Per case:

| Case | Fix |
|---|---|
| mailbox-storage-notice | auth.dmarcResult none. Strip Vigilo "contains the name of an existing company". Add a spot on the trace recipients row. Level stays B. |
| parcel-address-text | Give the brand's genuine sender ID somewhere in the tools (brand help page in URL intel, or a `businessRecords` entry). Strip "contains a courier brand name". |
| staff-portal-login | `arrivedFrom`: name the Check Point blade or rule that alerted on an Accept. Optionally add the carrying mail as a `mailboxSearch` row so purge has a target. |
| ergonomic-chair-sale | Move to intermediate. Map h2/h3/h4 bulk headers to `bulk_marketing` (as clears, or as spam evidence). Replace the DKIM `b=` (copies the `p=` key, keyboard run). Fix CASE-DESIGN.md, which still says SPF fail plus body-hash failure. |
| streaming-payment-update | auth.dmarcResult none. Strip "one letter from a streaming brand", "No request goes to flickwave.tv", "which is why a template...". h3 PHPMailer -> `sending_software`, not brand_inconsistency. |
| social-page-notice | Strip "contains a social-network brand with one letter missing", "Nothing on the page is served from circlo.network". Replace the repeating DKIM `b=` chunks. |
| authenticator-reregistration | AD FS sign-ins -> `signInLog` rows naming the two accounts. reset_credentials and review_mfa_methods target those accounts. Strip "resembles medcorehealth.org", "not an AD FS farm of record". Consider making aitm_proxy required plus scope (then advanced). |
| ceo-quick-task | Move to beginner. Remove "The CEO's real mailbox is..." from the trace (put the real address in `businessRecords` directory). Required action contact_actor_user for the colleague who replied. Fix the repeated `Vb0Nw5Kz8Pj1Fh6Sd3Ye2` in the DKIM key. Vigilo "customer brand name" wording. |
| courier-tracking-text | Add one ticket fact on whether the user expects a parcel. Add a clears entry for s9 (brand-owned short domain) and s1 (sender ID matches the November thread). |
| mobile-plan-text | Move to beginner. Actions: block_number_mdm or report_carrier plus user_guidance instead of mark_spam. Clears on s10 and s1. |
| wallet-activity-review | Strip "contains a payments brand name", "No request goes to paylio.money". ARC set per W2-1. Stays intermediate. |
| contest-vote-text | `impersonates_contact` on s2. Actions: user_guidance and warn the impersonated colleague; remove the email-only actions from its options via the channel filter. |
| container-booking-reply | headerSpot on the ESMTPSA hop `[203.0.113.93]` keyed as `sending_software` or `unexpected_thread`, bonus. Strip "replies to old third-party threads with encrypted ZIP attachments" and "Windows hides known extensions...". Add `X-Mailer: Microsoft Outlook 16.0` to explain Thread-Index. Make the payload URL reachable. Optionally add a sign-in row for k.schmidt to answer "stolen from whose mailbox". |
| voicemail-notification | Strip "(SVG smuggling)", "Mark-of-the-Web was carried...", Vigilo "voicemail notifications with HTML attachments". headerSpot on the Roundcube HTTP POST hop `[203.0.113.104]`. Add `endpointEvents` for WKS-QB-033 with the downloaded file hash (today only the size ties play.html to the payload). Proxy time zone. C2 URL reachable. |
| sso-session-page | Okta System Log -> `signInLog` rows. The relayed auth event carries j.lee's Mac UA and IP 203.0.113.160. The later AWS and GitHub SSO rows carry the attacker UA. Add the lure URL (go.meetro.io) as a reachable URL and key open_redirect on it, not on s1. Brief: drop "approved the push, the page reloaded" detail or keep for advanced only. Actions: revoke_downstream, block_ip. Proxy time zone. |
| fintech-forum-programme | Consider the more common pattern: Return-Path on the ESP bounce domain (SPF pass, not aligned), DMARC pass on aligned DKIM. Or keep the apex bounce with a note in the debrief. Clears on aligned DKIM (h-spot) and the attendee rows in mailboxSearch. Set authDecisive. |
| membership-renewal-hold | Move to intermediate. Add h4 (CAT:SPOOF) to dmarc_fail spots. h5 Message-ID as bonus. Remove the mailbox-store hop and EndToEndLatency (quarantined copy). Move "Genuine Cartwell mail last month..." to a `mailboxSearch` row (earlier genuine message with its own headers). Strip Northwatch "exact-domain spoofing of retail brands". Set authDecisive. |
| wallet-sign-in-notice | Remove the Intune sentence from the brief. Intune and Zscaler -> `businessRecords` (MDM) and proxy rows. Then it stays advanced; otherwise intermediate. |
| supplier-remittance-update | As is: advanced. Fix the 203.0.113.131 clash (new IP). selector1 DKIM as a CNAME chain to Microsoft. Check the cross-tenant headers against a real M365-to-M365 sample before changing them. Fix the "as published on 2026-12-09" date (after the case date). Actions: hold_payment, notify_partner, call back on the ERP number. Debrief: one line on EU Verification of Payee (mandatory for euro-area PSPs since 9 Oct 2025), which would MATCH here and give false comfort. Build the expert variant in Wave 4. |
| contract-signature-request | As is: advanced. Make the 1 Dec thread an openable `mailboxSearch` message with headers, and the calendar a `businessRecords` entry. Accept verify_out_of_band as right, not neutral. ARC per W2-1. Route 53: 4 name servers. |
| shared-file-viewer | Strip "text drawn by boxlane-share.com", "styled as a browser window", "Okta: no sign-in attempt ... (FIDO2)" (put raw Okta rows in signInLog). Add proxy rows (caution override, POST with request size, e.steiner). Add a domain lookup for the carrying sender's domain. Actions: notify_partner; block_sender target = the single partner address, never the partner domain. Level advanced. |
| corporate-card-alert-text | Remove the 10:09 "me" bubble (iOS alphanumeric thread), or move it to a separate thread with the caller's number. Key: required indicator on s5/s6 "code purpose contradicts the pretext" (unusual_request, already partly). Actions: call_bank_known_number, check transactions since 3 Dec, endpoint triage. Add t.braun's answer about the 3 Dec sign-in to the brief. Expert variant in Wave 4 drops "Read him the code". |
| network-message-page | Drop the OPTIONS row (native form POST) or change the source to `fetch()` with JSON. UA on every proxy row. POST bytes as request size. New IP (clash with supplier). Add a domain lookup for `workvine-inbox.com`. Brief: start from the user's report only (expert variant), or keep and call it advanced. |

Certificates: every "Let's Encrypt R10/R11" with notBefore in December 2026 becomes a Gen Y intermediate (G8). Cases: authenticator-reregistration, container-booking-reply, contest-vote-text, ergonomic-chair-sale, membership-renewal-hold, network-message-page, parcel-address-text, shared-file-viewer, social-page-notice, sso-session-page, voicemail-notification, wallet-activity-review.

Level moves (update `level` and CASE-DESIGN.md section 1 and the coverage matrix):
- ceo-quick-task I->B
- mobile-plan-text I->B
- ergonomic-chair-sale B->I
- membership-renewal-hold A->I
- wallet-sign-in-notice stays A only after the brief fix
- supplier-remittance-update E->A
- contract-signature-request E->A
- shared-file-viewer E->A
- network-message-page E->A

## Wave 4: expert rebuild and benign twins

Every expert case follows these rules:
- the deciding evidence is only in raw tool rows;
- the brief is the user's words;
- no Reply-To in the client view;
- scope plus targeted actions carry the grade.

New expert cases (variants of existing ones):
1. Supplier VEC without Reply-To. The attacker replies from the hijacked mailbox, an inbox rule hides replies, and the holder name matches the vendor at an SE neobank IBAN. Left to find: the phone swap, the PDF creation time after the disclosure, and the process rule (call the ERP number).
2. Contract variant where the earlier thread itself came from a look-alike domain (punishes "a thread exists, so it is fine").
3. Network-message variant that starts from the user report only. The learner finds the POST in the proxy rows.
4. Corporate-card variant without "Read him the code". The code purpose ("approve new payee TRADEWAVE LTD") contradicts the pretext.

Benign twins (same brand or infrastructure as a malicious case), target about 40 percent non-malicious at expert:
1. A genuine, frightening vendor security notice (promised in CASE-DESIGN, missing).
2. A genuine Inkpath envelope vs one sent from a real Inkpath account opened by an attacker.
3. A genuine courier text vs a spoofed sender ID that lands in the same thread.
4. A genuine M365 quarantine notification vs a fake one.

New intermediate case: payroll-diversion BEC from a look-alike internal domain, with no gift cards and Reply-To only in the headers.

All of these go through soc-phishing-case-designer and the lead review before acceptance.

## Wave 5: re-test

- Rebuild the play pack from the UI view (W1-10).
- Same six testers.
- soc-ux-ui-reviewer and hts-copy-clarity on the new flow.
- soc-security-assessor on the key split (skills, scope, clears, gatewayStamp) and the grader.
- Then Tal.

## Do not undo (specialist's keep list)

- Timestamps agree to the second (DKIM `t=`, Postfix, EOP, Gmail).
- Regional EXO host names per tenant.
- Network-Message-Id equals Filtering-Correlation-Id.
- PTR encodes IP for EXO outbound.
- The valid IBAN checksum.
- 199-day DigiCert and 90-day LE validity.
- Route 53 NS numbering.
- RFC 5737 documentation ranges and private ASNs.
- The base64 tracking id in the QR.
- Benign footer links that resolve to the real sites.
- The real Okta IDX paths and field names.
- Cloaking by ASN with the proxy log as proof.
