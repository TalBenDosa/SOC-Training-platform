# Round 4 run brief (lead, 2026-12-12): path A, follow-up findings, tier-3 patterns

Branch `feat/phishing-investigation` in `C:/dev/soc-phishing`. Local only: never commit, never push, never merge (the lead commits after review). Four designers (A to D) work in parallel, each on its own files.

## Tal's decision (2026-12-12, path A)
The levels now differ by the investigation AFTER the verdict. The verdict weight falls with level; non-malicious look-alikes, scope, follow-up findings and targeted actions rise.

| Level | Verdict | Indicators | Worksheet | Scope (incl. follow-ups) | Actions |
|---|---|---|---|---|---|
| Beginner | 30 | 30 | 20 | 0 | 20 |
| Intermediate | 25 | 30 | 20 | 0 | 25 |
| Advanced | 15 | 30 | 15 | 20 | 20 |
| Expert | 10 | 30 | 15 | 20 | 25 |

So at advanced and expert the scope (who received, which accounts, which hosts) and the follow-up findings are worth more than the verdict. Make them real decisions: rows that are in scope and rows that are not (quarantined copies, other users' normal sign-ins, hosts that did nothing).

## New in the model: follow-up findings (`KeyIndicator.followUp`)
Read the comment on `followUp` in `src/lib/phishing/types.ts`. A follow-up is what the attacker did AFTER the click: the stolen session reused, a mailbox rule created, a card or payee used, a token refreshed, a payload run, a second victim.
- Advanced and expert malicious keys only. Every such key needs at least one follow-up, and at least one other required indicator that is not a follow-up.
- `followUp: true`, `weight: "required"`, type from the Aftermath family (`account_misused`, `payload_ran`, `credentials_submitted`, `user_replied`). The first victim's own POST of the form stays an ordinary indicator; a second user's POST can be a follow-up.
- Spots: tool rows only (sign-in rows, endpoint rows, proxy rows, mail-search rows, business records). The learner finds it by flagging that row with the right Aftermath label; it is scored in the scope part.
- Every value carries over between rows: the same user (UPN or bare name as the source writes it), host, IP, session id, token or device id, and strict time order (click, then the POST, then the replay, then the rule or the payee change). The user of an `account_misused` row is in `scope.accounts`; the host of a `payload_ran` row is in `scope.hosts`. The gate checks both.
- `proof` names the tool (Sign-ins, Endpoint, Proxy, Mail search, Records...), `explain` says what the attacker did and which values join it to the click.
- A real stack would log it: Entra or Okta sign-in rows (non-interactive token use, a new session from the relay IP, a new authenticator), Exchange or Workspace audit records (New-InboxRule / a filter with its parameters, Set-Mailbox forwarding), ERP or HR change records, card or bank audit rows, EDR process and network rows.

## Tier-3 patterns to break (Tal 2026-12-12)
- (a) A malicious case where the user noticed nothing. The case opens from a system alert (an impossible-travel, unfamiliar-sign-in or token alert, an EDR detection, a finance control flag), not from a user report. The brief is the alert record and what the ticket system holds (alert name, time, user, the row that fired), never a conclusion. The artifact is the message the analyst found by searching back; say that neutrally (for example in `reportedBy`: "Found by mail search for alert ALR-..., not reported by the user").
- (b) A legitimate case where something odd did happen (a real alert, a real unexpected prompt, a real new domain), and the records explain it.
- (c) A malicious case that a change record almost covers: the record exists, but for another domain, another date, or approved by someone without the authority.

## Level rules (unchanged, see `src/lib/phishing/levelRule.ts`)
Expert: artifact and ticket neutral (no pasted link, no outcome words: no "submitted", "POST", "logged", "flagged", "blocked", "compromised", "took over", "sign-in from"); the verdict needs a join of two sources on a shared value; no loud artifact cue among required indicators; `decides` on the deciding indicator(s) with the tool named in `proof`. Scope and targeted actions (`targets` and `wrongTargets` from the page's own candidates). Non-malicious expert keys: 0 required indicators, 3 or more decoys, 2 or 3 clears.

## Read first
1. `src/lib/phishing/types.ts`, `src/lib/phishing/levelRule.ts`, `src/lib/phishing/grade.ts` (the header comment).
2. `research/phishing/WAVE4-RUN-BRIEF.md` "Rules for every expert case", "World rules" and "Domains": all still apply, except that our gateway stamp is now shown at every level (R3) and "today" stays Tuesday 2026-12-08.
3. `research/phishing/R3-RUN-BRIEF.md` "What changed in round 3" and "Safety filter".
4. `research/phishing/CASE-DESIGN.md` sections 1, 5, 7, 8, 9.
5. `scripts/validate-phishing.ts` and `scripts/phish-gate-r3.ts` (the gates).
6. The cases named as templates in your assignment.

## Rules that are new or sharpened this round
- Tool text is raw facts only. No conclusions in sandbox lines, record fields or notes ("no download", "nothing loaded from", "not the real", "harmless", "phishing", "malicious"). Write what the tool saw.
- Benign spots at least as many as indicator spots, and every case has benign rows next to its follow-up rows (other users' normal sign-ins, the victim's own baseline).
- Fictional brands only (`src/lib/phishing/brands.ts`, fixed looks in CASE-DESIGN section 7) or one-off fictional organisations you invent and register-check. Never the five platform companies (NexaCorp, QuantumBank, MedCore, RocketStack, GlobalLogis) or Vantage. No real person's name, no em dashes, English only.
- New organisations: never one already used. Used so far: Fenmarrow Water, Corrabeg Wines, Ösmarby kommun, Kessring Ingenieure, AZ Meerhoven, Quillbarrow Software, Museum Hallebrook, Velmaren Tandzorg, Elbquai Spedition, Brunnmatt Broker, Pakkasranta Games, Ersparniskasse Lindenau, Farmagros, Trekvault Telematics, Fondation Aubrelle, Isarkant Bau, Traunfeld University, Vescarta Hotels, Paekivi Studio, Hollinbrook Learning Trust, Tollmere Shipping, Mercavia, Fjordrekrutt, Rathmoy Ceramics, Hollerbusch Backstuben, Kelvara Trading, Kaurivale Growers, Isbrevik Polar Institute, Dopravní podnik Korvany, Sotlavia Lab Supply (grep `org:` in `src/lib/phishing/cases` for the full list before you pick).
- Every domain you invent: RDAP, NS lookup through 8.8.8.8 and 1.1.1.1, exact-string web search, recorded in YOUR file `research/phishing/domain-checks-r4<letter>.json` (same format as `domain-checks.json`; the gate reads every `domain-checks-*.json`).

## Safety filter (Tal, standing decision)
If you are stopped on a case, do not retry it and do not reword it to get around the stop. Leave that case's files as they were (delete your new files for a new case), write one line in your notes ("stopped on <case>"), and go on.

## Files you may touch
- The case and key files of YOUR cases only.
- `src/lib/phishing/cases/index.ts` and `src/lib/phishing/keys/index.ts` for a NEW case only: small Edit calls (re-read before each edit; never rewrite the whole file).
- `research/phishing/domain-checks-r4<letter>.json` and `research/phishing/r4-notes-<letter>.md` (organisation row, case notes, authentication row, the deciding evidence, follow-ups and how values carry over, references, anything open).
- Nothing else: not types.ts, the gates, the grader or components. The lead is changing the grader and the gate at the same time; if the model lacks something, say so in your notes and work around it.

## Acceptance (run before you hand over; another designer's half-written case is not yours)
```
PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts
npx tsx scripts/phish-gate-r3.ts
npx tsc --noEmit
npx vitest run src/lib/phishing
npx eslint src/lib/phishing
```

## Allocations (one IP = one ASN and one country across the set)
- A: IPs 192.0.2.26 to .45, 198.51.100.120 to .135; ASNs AS64700 to AS64704.
- B: IPs 192.0.2.85 to .95, 203.0.113.1 to .20; ASNs AS64705 to AS64709.
- C: IPs 192.0.2.170 to .179, 198.51.100.238 to .254; ASNs AS64710 to AS64714.
- D: keep the IPs and ASNs a reworked case already has; new ones from 203.0.113.180 to .189, 198.51.100.140 to .149; ASNs AS64715 to AS64719.

## Assignments

### Designer A: new expert case, malicious, email, opens from an identity alert (pattern a)
The user noticed nothing. The case opens from an identity alert on the user (for example an Entra ID Protection risk detection such as unfamiliar sign-in properties or an anomalous token, or an impossible-travel alert), raised some time after the click. The analyst searched back and found the message whose link the user opened. Adversary-in-the-middle credential and session theft behind a fictional-brand lure (for example a Boxlane shared file or an Inkpath signature request), the artifact clean on a careful read. Follow-ups (at least two): the stolen session replayed from the relay or another attacker IP (same session or correlation id, other user agent), an inbox rule created through that session (audit record with its real parameters), and if it fits a second recipient who also opened the link (scope decision). Benign look-alikes in the rows: the user's own sign-ins, another user's legitimate travel sign-in. Exchange Online with Entra ID, or Google Workspace with Okta. Country: Ireland or Austria. Template: `speakers-checkin-invite`, `sso-session-page`.

### Designer B: new expert case, malicious, email, a change record almost covers it (pattern c)
The organisation really is moving staff sign-in to a new domain: a change record and an IT all-staff announcement (openable in mail search, with our stamp) name the new domain exactly. The attacker registered a look-alike of that NEW domain (another TLD, a plural, a hyphen) and mailed a "reminder" in the announcement's style. The user signed in and approved the prompt. The record almost covers it: the analyst must compare the exact domain in the record (and its DNS: the CNAME to the organisation's own IdP tenant, its own name servers) with the one in the message and the proxy rows. Follow-ups: the session replayed from the relay IP and a new sign-in method added for the user. The legitimate sister case is `staff-sign-in-address` (Kaurivale Growers): do not copy its organisation, domains or wording. Country: Canada or Portugal. Template: `staff-sign-in-address`, `sso-session-page`.

### Designer C: new expert case, legitimate, opens from a system alert where something odd really happened (pattern b, with the alert opening of pattern a)
A system alert opens it (for example the web proxy's DLP alert that card data was posted to a newly registered domain, an EDR detection, or an identity alert). The odd thing really happened, and the message behind it is genuine; the business records explain it (a contract, a change record, a purchase order, a travel booking). It must not be a twin of `staff-sign-in-address`, `bank-device-text` or `wallet-sign-in-notice` (different mechanism, different brand). Fictional brand from the registry (for example Tripsela travel, Cartwell marketplace, Paylio wallet) or a one-off fictional partner. Scope is a non-malicious scope (optional values only). 3+ decoys, 2 or 3 clears, 0 required indicators. Country: Portugal, Belgium or the Netherlands (not the one B uses).

### Designer D: reworks of three advanced cases (follow-ups and pattern a)
1. `supplier-remittance-update` (advanced, malicious): it now opens from the ERP's four-eyes control, not from Finance. An AP clerk entered the bank-detail change from the email (the clerk noticed nothing); the second approver's control flagged it to the SOC. Follow-ups: the clerk's reply to the look-alike Reply-To domain (mail-search row), the pending vendor-master change in the ERP (record row). Both `user_replied`. Keep what is right in the case (authentication, thread, the VoP line); update brief, records, key, actions (hold_payment, notify_partner, verify_out_of_band with the ERP number, block the look-alike) and scope.
2. `shared-file-viewer` (advanced, malicious): Okta requires FIDO2, but the directory password still opens the HR portal (record e15). Add the follow-up a real stack would log: the HR portal sign-in with her password from an attacker IP after her POST, and a salary bank-account change in that session (HR portal audit rows). `account_misused`. Update key, actions and scope. Note: `hold_payment` is offered on email cases only; if the right action is not offered on a web case, use what is offered and write the gap in your notes.
3. `container-booking-reply` (advanced, malicious): today no host is in scope. Add a second victim: a colleague who was on the thread (CC) got the same reply and opened the ZIP; her EDR rows show the script run, the download and the loader run (`payload_ran`), with the mail-search row showing her copy delivered. Torben's host stays clean (a decision). Update ticket (the EDR timelines of both notebooks attached, neutral), key, actions (isolate_host with her host as target, Torben's as wrongTarget) and scope.
