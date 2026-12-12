# Round 4 notes, designer D (2026-12-12)

Three advanced malicious reworks: follow-up findings (`followUp: true`), and for supplier-remittance-update the pattern (a) opening from a finance control. Organisations, mail platforms and authentication rows are unchanged (no new organisation, no new domain). Nothing was stopped by the safety filter.

Acceptance run on the branch after the edits: `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts` PASS (31 cases), `npx tsx scripts/phish-gate-r3.ts` clean, `npx tsc --noEmit` clean, `npx vitest run src/lib/phishing` 61/61, `npx eslint src/lib/phishing` clean. A perfect submission grades 100 on all three with the current grader; a verdict-only submission 32 to 40.

## New values in the world
- IP 203.0.113.181, AS64715 (Fibrelune SAS), France: a residential proxy exit (shared-file-viewer). Name searched (no company of that name found).
- Kuvanta Pay UAB, Vilnius (an invented e-money institution in an HR audit row): searched, no company of that name. ("Nerivio Payments" was rejected: Nerivio is a real product name.)
- Kvisthøj Emballage ApS (an invented Danish vendor in a benign ERP change row): searched, no company of that name.
- People (invented, one case each): s.abildgaard (AP clerk) and j.thybo (AP second approver) at Farmagros; Jule Ostendorf (j.ostendorf, Operations) at Elbquai Spedition.
- Domains: none new. hr.fondation-aubrelle.org is a host under the organisation's own, already checked domain. So there is no `domain-checks-r4d.json`.
- Unused from my allocation: 203.0.113.180, .182 to .189, 198.51.100.140 to .149, AS64716 to AS64719.

## supplier-remittance-update (Farmagros, Exchange Online EU, advanced, malicious)
Pattern (a): nobody reported it. The ticket is the ERP control alert: FIN-VM-07 "Vendor bank change: bank country differs from vendor country" on change request CR-2026-0912 at 15:02. The change was entered by s.abildgaard at 14:31, and j.thybo's second approval is on hold. The message is the source document the change names, and mail search found it in the AP mailbox (`reportedBy`: "Not reported by a user: found by mail search ..."; folder Inbox). The authentication, the thread, the Reply-To, the VoP note, the attachment and the decoys are kept.

Time order and carry-over:
1. 14:06:13: delivered to r.holmgaard and ap@farmagros.dk (mail search e1, e2). Reply-To in the headers (h2): anna.berg@lindqvist-medical.se.
2. 14:24:51: **follow-up e9** (`user_replied`). s.abildgaard@farmagros.dk sends "RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status" to anna.berg@lindqvist-medical.se, the Reply-To address of h2, Sent (outbound). She replied from her own address to a message in the automapped shared mailbox, as Outlook does by default.
3. 14:31:07: **follow-up e10** (`user_replied`, accepts `payment_request`). ERP change log CR-2026-0912, requested by s.abildgaard: the IBAN, BIC and account holder from the email, the email of 14:06 as the source document, call-back "-", and a payee name check "Match: Lindqvist Medical Supplies SIA" (a Riga company registered with the supplier's name) (the VoP false comfort, now shown in a row). Assigned to j.thybo; on hold by FIN-VM-07 at 15:02:44.
4. 15:02: the alert, then the ticket.

Benign rows next to them: CR-2026-0907 (the same clerk, a postal-address change for another vendor, signed form, call-back logged, approved 11:20; clear `approved_change`), the 7 December genuine thread (clear `known_thread`), and older supplier mail rows. Vendor master e4 adds "Owner: r.holmgaard" and "Pending change: CR-2026-0912".

Required indicators: reply_to_mismatch h2 (deciding), new_domain h2/w3 (deciding), unusual_request e4 (deciding, ERP vendor master), payment_request (body), follow-ups e9 and e10. The bonuses are unchanged.

Actions (required): hold_payment, verify_out_of_band (call +46 8 465 004 70 from the ERP), notify_partner, block_sender targets lindqvist-medical.se and wrongTargets lindqvistmedical.se, contact_actor_user targets s.abildgaard@farmagros.dk, escalate_finance, purge_mailboxes. Wrong: release_message, mark_spam, isolate_host, block_hash, reset_credentials. notify_user was dropped because no user reported the message.

Scope: recipients r.holmgaard@farmagros.dk and ap@farmagros.dk; accounts s.abildgaard@farmagros.dk (she replied and acted); hosts none. Account candidates on the page: s.abildgaard, j.thybo, r.holmgaard (from record fields), so the pick is a decision. The external recipient anna.berg@lindqvist-medical.se appears among the recipient candidates and is not in scope.

## shared-file-viewer (Fondation Aubrelle, Exchange Online EU with Okta, web, advanced, malicious)
Okta requires FIDO2, but the directory password still opens the HR portal (record e15). The sign-in log is now a SIEM view of the Okta System Log plus the HR portal's directory-bind sign-ins.

Time order and carry-over:
1. 10:24:12: her POST of the form to auth.php (proxy e6, WKS-AU-012). It stays an ordinary required indicator (`credentials_submitted`, deciding).
2. 10:29:47: **follow-up e18** (`account_misused`). HR portal sign-in, user a.fauvel@fondation-aubrelle.org, directory password, from 203.0.113.181 (AS64715 Fibrelune SAS, Paris) with Chrome 158, session hrp-9b27e6c4a1. Her own rows are from 192.0.2.59 (Lyon) with Edge 159, and her workstation is on the Lyon proxy at the same time.
3. 10:31:20: **follow-up e20** (`account_misused`, accepts `payment_request`). HR portal audit record, user a.fauvel, session hrp-9b27e6c4a1, source IP 203.0.113.181: the salary bank account changed from FR...189 to LT...2207 (Kuvanta Pay UAB, Vilnius), from the December payroll (cut-off 2026-12-10 12:00).
4. 10:40: her ticket. 10:51: the sandbox replay.

Benign rows next to them: her own HR portal sign-in on 3 December from the office (e19, in her usual_pattern clear with e8 and e11), l.perrin's HR portal sign-in at 09:12 (e17), and her emergency-contact change at 09:14 in that session (e21). e17 and e21 form a usual_pattern clear that also accepts approved_change.

Required indicators: fake_browser_ui s9/s10 (deciding), form_offsite s12/e6 (deciding), credentials_submitted e6 (deciding), unusual_request s14, follow-ups e18 and e20.

Actions (required):
- block_url targets the page URL and auth.php.
- reset_credentials targets a.fauvel; wrongTargets s.garnier and l.perrin.
- revoke_downstream targets a.fauvel; wrongTargets l.perrin. A password reset does not end the HR portal session.
- block_ip targets 203.0.113.181; wrongTargets 192.0.2.59 (our office egress).
- check_clicks, purge_mailboxes, notify_partner.
- block_sender m.brunner@alpstein-vv.ch is optional; its wrongTargets is alpstein-vv.ch.

Wrong: isolate_host.

Scope: recipients a.fauvel; accounts a.fauvel; hosts none (WKS-AU-012 is offered and is correctly left out).

## container-booking-reply (Elbquai Spedition, Exchange Online Germany, advanced, malicious)
Second victim. Jule Ostendorf was on Cc of the October thread: m1, the quoted headers in the body and the Python-written reply now carry her Cc (DKIM h= includes Cc). With two recipients, the ESMTPSA Received lines drop the single-recipient "for <...>" clause, as Postfix does. Message trace 2/2. The ticket stays Torben's report, and it now attaches the EDR timelines of both recipients' notebooks, worded neutrally.

Time order and carry-over:
1. 09:26:07: delivered to t.ahlgrimm (e1) and j.ostendorf (e13): the same Message-ID <179671836255.6236.8944194919809382952@DESKTOP-JQ4M0TA>.
2. 09:33:52 to 09:35:17: **follow-up e17 to e24** (`payload_ran`, accepts `malicious_hash`), host EQ-NB-0377, user j.ostendorf:
   - OUTLOOK.EXE saves Booking_48817_docs.zip with the attachment's hash (c88555ff...).
   - explorer.exe extracts Temp1_Booking_48817_docs.zip\Booking_48817_docs.pdf.js with the inner script's hash (2570e299...) and starts wscript.exe on it.
   - wscript.exe connects to 203.0.113.86:80 and writes q8.dat with the sandbox DLL hash (e8345de5...).
   - rundll32.exe q8.dat,DllRegisterServer, then ConnectionSuccess to 203.0.113.87:2222 at 09:34:16 and 09:35:17.

   Every hash and address matches the attachment tool's sandbox run.
3. 09:41: Torben reports.

Torben's EQ-NB-0418 stays clean, and leaving it out is a decision. His rows are a usual_pattern clear, and isolating his host is a wrongTarget. Benign rows next to the chain: her morning Outlook start (e16), her sign-in (e15, in the usual_pattern clear with Torben's), and her copy of the October message (e14).

Sandbox lines cleaned to raw facts: "TLS connections ...: 5 in the 5-minute run" and "PDF viewer processes started in the run: none" replace "every 60 seconds" and "No PDF is opened".

Required indicators: compromised_sender h7 (deciding), sending_software h5/h8/h9 (deciding), malicious_hash a1 (deciding), risky_attachment a1, unexpected_thread, follow-up e17 to e24.

Actions (required):
- isolate_host targets EQ-NB-0377; wrongTargets EQ-NB-0418.
- purge_mailboxes, block_hash.
- block_url targets http://203.0.113.86/gate/q8.dat.
- block_ip targets 203.0.113.87.
- notify_partner, check_clicks.
- Optional: block_sender m.lindholm@nordhavn-shipping.dk (wrongTargets nordhavn-shipping.dk), and reset_credentials j.ostendorf (wrongTargets t.ahlgrimm).

Wrong: release_message, mark_spam. isolate_host is no longer wrong.

Scope: recipients t.ahlgrimm and j.ostendorf; accounts none, with j.ostendorf optional (no row shows her account used); hosts EQ-NB-0377.

## References added
- shared-file-viewer:
  - FBI IC3 PSA I-091818-PSA (2018), payroll diversion through HR self-service portals after credential theft.
  - Microsoft Threat Intelligence, Storm-2657 "payroll pirate" reporting (October 2025).

## Open
1. **No payroll or payment action on web cases.** hold_payment (and escalate_finance) are offered on email (and SMS) only. In shared-file-viewer, the right real-world step is to have Payroll restore a.fauvel's bank account before the 10 December cut-off and hold the transfer. The page cannot grade that, so the summary says it and the key grades revoke_downstream and block_ip instead. Suggest offering hold_payment on web cases, or a generic "Freeze the account or payroll change in the business system" action for all channels.
2. **The outbound reply in supplier-remittance-update is a row, not an openable message.** D6 requires our inbound stamp on every `mailboxSearch.messages` entry, and an outbound copy has none. If the lead wants learners to read the clerk's words, D6 needs an exception for "Sent (outbound)" messages.
3. **scope.accounts for user_replied.** I put the clerk who replied in scope.accounts, following the SCOPE_KINDS help text ("gave something away or replied"). The new gate checks the account_misused and payload_ran links only; please confirm the user_replied reading.
4. contact_actor_user in supplier-remittance-update has targets but no wrongTargets: contacting r.holmgaard or j.thybo is not harmful.
5. The grader in this run still uses the old weights (verdict 20 or 25, scope 15). The perfect and lazy runs above will change when the lead lands the path A weights.
