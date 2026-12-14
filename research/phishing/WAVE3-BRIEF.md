# Wave 3 and Wave 4 briefs for soc-phishing-case-designer

From: soc-phishing-lead, 2026-12-11. Branch `feat/phishing-investigation` in `C:/dev/soc-phishing`. Local commits only: never push, never merge.

Read first, in this order:
1. `research/phishing/PLAYTEST-2026-12-11-fixes.md` (the fix list; the per-case table in "Wave 3" is part of this brief).
2. `src/lib/phishing/types.ts` (the data model after Wave 2: `gateway`, the W2-2 tools, `org`, `scope`, `ActionSpec`, new labels and actions).
3. `research/phishing/CASE-DESIGN.md` (sections 5, 7, 8 and 9 stay the conventions, except where this brief replaces them).
4. `research/phishing/legal/TRADEMARK-CASELAW-he.md` and `src/lib/phishing/brands.ts` (fictional brands only).

The gate is the acceptance bar. Today `npx tsx scripts/validate-phishing.ts` passes and lists what the cases still owe as PENDING. When you hand over, ALL of these pass:

```
PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts   # every PENDING becomes a FAIL
npx tsc --noEmit
npx vitest run src/lib/phishing src/app/api/phishing
npx eslint src/lib/phishing
```

Wave 3 is the strict gate minus the Wave 4 items (marked below). Then the lead reviews every case (one review card each) before anything is accepted.

---

# WAVE 3: rewrite all 23 cases, with 23 new victim organisations

Open each case file and its key once, and do everything for that case in that pass.

## 3.1 The organisations (Tal, 2026-12-11)

Replace NexaCorp, QuantumBank, MedCore, RocketStack and GlobalLogis with **23 varied fictional victim organisations**, one per case. Nothing from the five platform companies stays in a phishing case: no name, domain, tenant id, host name, roster user, office IP, banner text or product stack.

Vary across the 23:
- **Sector:** for example a regional hospital trust, a law firm, a municipality, a university department, a freight forwarder, a dental chain, a wine importer, an engineering consultancy, an NGO, a hotel group, a credit union, a games studio, a school district, a pharmacy wholesaler, a construction firm, an architecture practice, a museum, a recruitment agency, an insurance broker, a SaaS start-up, a utility, a shipping agent, a retail chain. Personal-mail cases (Orbimail, Flickwave, circlo...) still sit in an organisation's SOC: the user reported a personal message from a work device, and the brief says so.
- **Size:** from about 15 staff to about 20,000.
- **Country and time zone:** at least eight countries; English-speaking and not. Every timestamp, Received hop, proxy and log row follows the organisation's time zone or says UTC.
- **Mail platform:** the headers must match it.
  - Exchange Online (EOP layout, `X-Forefront-Antispam-Report`, cross-tenant headers, regional host names). EOP writes no authserv-id in Authentication-Results.
  - Google Workspace (`mx.google.com` hop, `ARC-*` from google.com with `i=1`, AR authserv-id `mx.google.com`).
  - A self-hosted Postfix or Exchange Server behind a secure email gateway, written as data only (the gateway's own X- headers and its own authserv-id, for example `mx1.<org-domain>`).
  - At least two organisations on each of the three.
- One external-sender banner per organisation, word for word in its cases.

For each organisation, fill `org` on the case (`types.ts` `PhishOrg`: name, sector, country, size, mailPlatform, domain) and add a row to a new section of `CASE-DESIGN.md` (organisation table). Keep `company` as it is for now; the lead removes the field and the old roster and office checks after your delivery.

People: invented names only (never a real person). Users as `first-initial.surname` or the organisation's own format; one person is never the subject of two cases.

### Domains (Tal's rule, 2026-12-09 and 2026-12-11)

Every domain you invent (organisation domains, attacker domains, third-party and partner domains, infrastructure domains) is checked BEFORE you use it:
1. RDAP at the registry (rdap.org or the TLD's own RDAP server; 404 = not registered).
2. Live DNS NS lookup through two resolvers (8.8.8.8 and 1.1.1.1; NXDOMAIN = not delegated). For TLDs without public RDAP (.io, .co, .ch, .de, .eu), the NS lookup plus the registry's own WHOIS decide.
3. An exact-string web search for the name, so the organisation name is not a real company.

Organisation domains and attacker domains must be **unregistered**. Brand and third-party domains may be registered only if there is no site (parked pages count as a site; avoid them).

Record every check twice:
- in `research/phishing/domain-checks.json` (new file, machine-read by gate check G12):
  ```json
  { "checked": [
    { "domain": "example-org.eu", "role": "org", "checkedOn": "2026-12-12", "method": "RDAP rdap.org 404; NS 8.8.8.8 and 1.1.1.1 NXDOMAIN; web search no match", "result": "unregistered" }
  ] }
  ```
  `role` is one of org, brand, attacker, third-party, real-service; `result` is unregistered, registered-no-site or real-service (a real provider host shown as data, such as an EOP host).
- in `CASE-DESIGN.md` section 8 (date, method, list), as before.

Also re-check the existing brand and attacker domains you keep (section 8 lists them from 2026-12-09) and record them in the JSON, so G12 covers every domain in every case.

## 3.2 Level moves

Update `level`, CASE-DESIGN.md section 1, the case notes and the coverage matrix.

| Case | Move | Condition |
|---|---|---|
| ceo-quick-task | intermediate -> beginner | |
| mobile-plan-text | intermediate -> beginner | |
| ergonomic-chair-sale | beginner -> intermediate | |
| membership-renewal-hold | advanced -> intermediate | |
| wallet-sign-in-notice | stays advanced | only after the brief fix (Intune sentence out of the brief, MDM and proxy facts into the tools); otherwise intermediate |
| supplier-remittance-update | expert -> advanced | |
| contract-signature-request | expert -> advanced | |
| shared-file-viewer | expert -> advanced | |
| network-message-page | expert -> advanced | |

After the moves Expert is empty until Wave 4. That is expected.

## 3.3 Strip conclusions from tool text (G2)

Tool text shows raw facts only: what a sandbox rendered, what a request returned, what a log row says. Never a judgement, never the technique's name, never a comparison with the real brand. The gate's word list (`G2_WORDS` in `scripts/validate-phishing.ts`) covers screenshot notes, page titles, request notes, reputation notes, attachment details and sandbox lines, and the message trace note. Examples to remove: "contains a courier brand name", "resembles medcorehealth.org", "not an AD FS farm of record", "(SVG smuggling)", "Mark-of-the-Web was carried...", "text drawn by boxlane-share.com", "styled as a browser window", "one letter from a streaming brand", "No request goes to flickwave.tv", "which is why a template...".

The same applies to briefs and tickets at advanced and expert: the brief holds only what the user said and what the ticket system recorded, never the analyst's conclusion.

## 3.4 Move non-mail evidence into the structured tools (W2-2)

`messageTrace` keeps counts only; **delete every `messageTrace.note`**. Its facts move into rows:
- `signInLog` (IdP rows: time, user, app, eventType, outcome, clientIp, userAgent, sessionId, asn, location; `source` and `tz`).
- `endpointEvents` (EDR rows per host: FileCreated, ProcessCreated, ConnectionSuccess... with process, parent, command line, path, SHA-256, remote).
- `mailboxSearch` (delivery rows: time, recipient, sender, subject, status, messageId; earlier thread mails as `messages` with their own raw headers and body, opened with `open`).
- `businessRecords` (ERP vendor master, CRM, MDM, directory, calendar as key-value records).
- `proxyLogs` (every row has `userAgent`; `proxyTz` is set; `bytes` is the response size, and POST rows say the request size in the URL or category if you need it).

Rows that matter get a neutral spot id (`e1..eN`), and so do several rows that do not.

Per-case items from the fix list: authenticator-reregistration (AD FS sign-ins as signInLog rows naming the two accounts), ceo-quick-task (the CEO's real address as a directory record), container-booking-reply (payload URL reachable; a sign-in row for k.schmidt optional), voicemail-notification (endpointEvents for the host with the downloaded file hash; C2 URL reachable), sso-session-page (Okta rows into signInLog; see 3.5), membership-renewal-hold (the earlier genuine message as a mailboxSearch message with headers), wallet-sign-in-notice (Intune into businessRecords, Zscaler into proxy rows), contract-signature-request (the 1 Dec thread as an openable message, the calendar as a record), shared-file-viewer (raw Okta rows in signInLog; proxy rows for the caution override and the POST), parcel-address-text (the brand's genuine sender ID in a record or the brand's help page in URL intel), staff-portal-login (the carrying mail as a mailboxSearch row, so purge has a target).

## 3.5 Realism fixes

- **ARC sets (G5, RFC 8617):** an ARC instance is ARC-Seal, ARC-Message-Signature and ARC-Authentication-Results together, or nothing. Our own gateway's set goes in `gateway.stamp` (it is hidden with the stamp at advanced). An upstream forwarder's set stays in `rawHeaders` complete. Fix wallet-activity-review, contract-signature-request and supplier-remittance-update.
- **OPTIONS preflight (G7):** a proxy OPTIONS row exists only when the page source sends the data with `fetch()` or `XMLHttpRequest` and a non-simple request (JSON body, custom header). A native form POST sends no preflight. network-message-page: drop the OPTIONS row or rewrite the source to `fetch()` with JSON.
- **iOS threads (G6):** an iPhone cannot reply to an alphanumeric sender ID, so such a thread has no "me" bubbles. corporate-card-alert-text: remove the 10:09 reply or move it to a separate thread with the caller's number.
- **Evilginx user agent:** in an adversary-in-the-middle relay the IdP sees the VICTIM's user agent (the proxy relays it) from the attacker's IP. The attacker's own user agent appears only when the stolen session cookie is replayed (the later SSO rows into other apps). sso-session-page: the relayed authentication row carries j.lee's Mac UA and 203.0.113.160; the AWS and GitHub SSO rows carry the attacker's UA.
- **203.0.113.131 (G3):** one IP has one ASN and one country across all cases. network-message-page and supplier-remittance-update both use it with different hosts: give one of them a new address. The gate now checks IP lookups and A records together.
- **Let's Encrypt Gen Y (G8):** from 2026-05-27 the classic profile issues from YR1, YR2 (RSA) and YE1, YE2 (ECDSA). Every Let's Encrypt certificate with notBefore after that date names one of them. Cases: authenticator-reregistration, container-booking-reply, contest-vote-text, ergonomic-chair-sale, membership-renewal-hold, network-message-page, parcel-address-text, shared-file-viewer, social-page-notice, sso-session-page, voicemail-notification, wallet-activity-review. Sources: [Let's Encrypt, Gen Y hierarchy](https://letsencrypt.org/2025/11/24/gen-y-hierarchy.html), [profile changes May 2026](https://community.letsencrypt.org/t/upcoming-let-s-encrypt-profile-changes-on-may-13-20th-and-27th/247049).
- **DKIM blobs (G4):** RSA-2048 `p=` is about 392 base64 characters and its `b=` about 344; `bh=` (SHA-256) is 44. No 16-character run shared between any `b=`, `bh=` and `p=` anywhere in the set; no 10-character run repeated inside one blob; no keyboard runs. Generate them at random per message.
- **DKIM CNAME (Microsoft 365):** `selector1._domainkey.<domain>` and `selector2` are CNAMEs to `selector1-<domain-with-dashes>._domainkey.<tenant>.onmicrosoft.com`. Write them with `dkim: [{ selector, cname, record }]` (new in `types.ts`); the DNS tool shows the alias and then the TXT at the target. supplier-remittance-update first.
- **Quarantine hops (G9):** a quarantined copy never reached the mailbox store: no `Received: ... with HTTPS` mailbox hop and no `X-MS-Exchange-Transport-EndToEndLatency`. membership-renewal-hold.
- **Reply-To (Tal 7, built):** the reading pane no longer shows Reply-To; the learner presses Reply and the draft shows where an answer would go (`replyToSpot` sits there). Keep `replyTo` and `replyToSpot` in the data and the Reply-To line in the raw headers. Re-check every key whose `reply_to_mismatch` sits on `replyToSpot`: its explanation now says "the reply draft" or "the Reply-To header".
- From the per-case table: ergonomic-chair-sale's DKIM `b=` copies the `p=` key; social-page-notice's `b=` repeats chunks; ceo-quick-task repeats `Vb0Nw5Kz8Pj1Fh6Sd3Ye2` in the key; supplier-remittance-update's "as published on 2026-12-09" is after the case date.

## 3.6 Our gateway's stamp (W2-1, Tal 2026-12-11, option B)

Every email case gets `artifact.gateway`:
- `mxHop`: a substring that identifies exactly one Received header, the one our MX added (the first hop into the organisation).
- `authservId`: what our gateway writes (omit for Exchange Online, which writes none).
- `stamp`: Authentication-Results, Received-SPF where the platform writes it, and the gateway's own ARC set where it seals, folded as the real product writes them. Exchange Online: `spf=... (sender IP is ...) smtp.mailfrom=...; dkim=... header.d=...;dmarc=... action=... header.from=...;compauth=... reason=...` and `Received-SPF: Pass (protection.outlook.com: domain of ... designates ... as permitted sender)`. Google Workspace: `mx.google.com; dkim=pass header.i=@... header.s=... header.b=...; spf=pass (google.com: domain of ... designates ... as permitted sender) smtp.mailfrom=...; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=...`.

The page inserts the stamp right above `mxHop` at beginner and intermediate and keeps it on the server at advanced and expert (the debrief shows it after grading). Do NOT put our stamp in `rawHeaders`. The gate checks that the stamp agrees with the worksheet key (spf with spfAuthorizes, dkim with dkimValid, dmarc with dmarcResult; EOP's `bestguesspass` counts as none; header.from, smtp.mailfrom, header.d) and with `authservId`.

At beginner and intermediate, keys may put an indicator on a stamp value (a headerSpot inside the stamp, for example `dmarc=fail`), and the worksheet becomes "check the gateway's verdict against DNS". At advanced the same spot does not exist (the page drops it), so the indicator must sit on raw evidence.

## 3.7 Clears (W1-3)

Every legitimate and spam key has `clears` on the spots whose check proves the message is not an attack, with the reason (`CLEAR_REASONS`): brand_owned_domain, aligned_auth, known_thread, expected_by_user, consented_sender, real_infrastructure. Give two or three clears per case where the evidence exists, with `accept` where two reasons both hold. From the fix list: courier-tracking-text (s9 brand-owned short domain, s1 sender ID matches the November thread, plus one ticket fact on whether the user expects a parcel), mobile-plan-text (s10, s1), fintech-forum-programme (aligned DKIM header spot, the attendee rows in mailboxSearch; set `authDecisive`), membership-renewal-hold (set `authDecisive`). Spam cases can also cite with a right `bulk_marketing` flag (ergonomic-chair-sale: the BCL, `Precedence: bulk` and `List-Unsubscribe` header spots).

## 3.8 Scope data and targeted actions (W2-4, W2-5)

Every advanced case gets `key.scope = { recipients, accounts, hosts }`, every value taken from rows the page shows (`scopeCandidates()` in `collect.ts`: mailboxSearch recipients, signInLog, proxy and endpoint users, endpoint and proxy hosts). Put enough rows in the tools that the scope is a decision, not a list of one: the recipients include some whose copy was quarantined or junked; the sign-ins include normal rows for other users; the endpoint rows include hosts that only downloaded nothing. An empty list is a valid answer ("nothing else touched") and costs nothing when the learner leaves it empty.

Required actions at advanced name their targets with `ActionSpec`:
`{ action: "block_url", targets: ["<exact URL>"], wrongTargets: ["<the trusted host>"] }`. Targets must be values the page offers (`targetCandidates()`); the gate checks it. Beginner and intermediate keys keep plain action ids.

Use the new actions where the fix list says: hold_payment, notify_partner and a call back on the ERP number (supplier-remittance-update); contact_actor_user for the colleague who replied (ceo-quick-task); revoke_downstream and block_ip (sso-session-page); reset_credentials and review_mfa_methods on the two accounts (authenticator-reregistration); notify_partner and block_sender on the single partner address, never the partner domain (shared-file-viewer); block_number_mdm or report_carrier plus user_guidance instead of mark_spam (mobile-plan-text); user_guidance and warning the impersonated colleague (contest-vote-text); call_bank_known_number (corporate-card-alert-text). Accept verify_out_of_band as right in contract-signature-request.

Drop wrong actions that the case's channel does not offer (the gate lists them as W2-4).

## 3.9 New labels to use

`bulk_marketing`, `impersonates_contact` (contest-vote-text s2), `sending_software` (streaming-payment-update h3 PHPMailer; container-booking-reply ESMTPSA hop as bonus), `cloaking`, `forged_auth_stamp` (Wave 4 trap). `mass_recipients` now reads "Sent to many recipients at once".

## 3.10 What not to touch

Only `src/lib/phishing/cases/*`, `src/lib/phishing/keys/*`, the two `index.ts` files, `research/phishing/CASE-DESIGN.md` and `research/phishing/domain-checks.json`. Nothing else in the platform. New brands only through the lead (`brands.ts`). If the model is missing something, write it down for the lead instead of changing code.

Keep the specialist's keep list at the end of the fix list.

---

# WAVE 4: the Expert rebuild and benign twins

Starts after the lead accepted Wave 3. Same files, same gate (`PHISH_GATE_STRICT=1`, no exceptions).

## 4.1 Rules for every expert case

- The deciding evidence is only in raw tool rows (sign-ins, endpoint events, mail search, records, proxy rows, raw headers, DNS). The artifact may look clean.
- The brief is the user's own words and the ticket's facts. Nothing the analyst would conclude.
- No Reply-To shown (the reply draft only), no gateway stamp shown (hidden at expert by the page).
- Scope and targeted actions carry the grade: every expert key has `scope` and every required action that takes a target names it.
- About 40 percent of the expert set is legitimate or spam, each with clears.

## 4.2 The planted Authentication-Results (W2-7, Tal 2026-12-11)

At least two expert cases carry an attacker-inserted `Authentication-Results` (and, if you like, a `Received-SPF`) in `rawHeaders`:
- it sits BELOW our MX hop (added before our gateway received the message, by the sender or a relay);
- its authserv-id is not ours (a look-alike of the organisation's host, or a generic one such as `mx.mail-security.net`), RFC 8601 section 5;
- it claims `spf=pass dkim=pass dmarc=pass`, while DNS and the real identifiers say otherwise;
- a headerSpot on it is keyed as `forged_auth_stamp` (required in one case, bonus in the other), and the debrief explains why a stamp that our own gateway did not add proves nothing, and that receivers should strip AR headers that claim their own authserv-id.
The gate enforces position, authserv-id and the key spot. One of the two can be a benign variant: a genuine upstream relay (a mailing list or a forwarder) whose own AR is honest and sits in a complete ARC set, so the learner must not call every foreign AR malicious.

## 4.3 New expert cases (variants of Wave 3 cases)

1. **Supplier VEC without Reply-To.** The attacker answers from the supplier's hijacked mailbox; an inbox rule hides the real replies; the account holder name on the new IBAN matches the vendor (an SE neobank). Left to find: the phone number swap in the signature, the PDF creation time after the disclosure, and the process rule (call the number in the ERP vendor master). Debrief: one line on EU Verification of Payee (mandatory for euro-area payment service providers since 9 October 2025), which would show a MATCH here and give false comfort. Actions: hold_payment, notify_partner, verify_out_of_band with the ERP number as the record.
2. **Contract variant where the earlier thread itself came from a look-alike domain.** Punishes "a thread exists, so it is fine": the openable earlier message has its own headers that show the look-alike.
3. **Network-message variant from the user's report only.** No ticket summary; the learner finds the credential POST in the proxy rows (request size, destination, time after the page view).
4. **Corporate-card variant without "Read him the code".** The text the bank sent says what the code approves ("approve new payee TRADEWAVE LTD"), which contradicts the caller's pretext. Required indicator on that line; actions call_bank_known_number, transaction review since the date in the brief, endpoint triage.

## 4.4 Benign twins (same brand or infrastructure as a malicious case)

1. A genuine, frightening vendor security notice (promised in CASE-DESIGN, still missing).
2. A genuine Inkpath envelope, next to one sent from a real Inkpath account that an attacker opened.
3. A genuine courier text, next to a spoofed sender ID that lands in the same thread.
4. A genuine quarantine notification from the organisation's own mail platform, next to a fake one.

## 4.5 New intermediate case

Payroll diversion BEC from a look-alike internal domain: no gift cards, Reply-To only in the headers (and the reply draft), a request to change the employee's bank account before the payroll cut-off.

## 4.6 Hand-over

Each new case: visible file, key, registration in both indexes, organisation row and domain checks (3.1), coverage matrix and case notes in CASE-DESIGN.md, strict gate, tsc, vitest, eslint. Then the lead reviews it; then Wave 5 (blind re-test with the six testers, UX and copy reviews, security review of the key split, then Tal).
