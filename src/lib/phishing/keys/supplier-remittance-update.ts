import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "supplier-remittance-update",
  verdict: "malicious",
  summary:
    "Vendor email compromise that our own staff already acted on. The message really comes from the supplier's Microsoft 365 account: SPF, DKIM and DMARC pass and align for lindqvistmedical.se, and it sits in a genuine " +
    "invoice thread. That is exactly why it is dangerous. The request moves EUR 86,420.00 from the supplier's long-standing Swedish account to a Latvian account held by a Riga company that borrows the supplier's name, " +
    "by email, three days before the payment run. The body only asks for 'our new account'; the account itself is in the attached letter, so the Attachment tool and the ERP records, not the reading pane, show where the money would go. Replies are steered to lindqvist-medical.se, registered on 2 December, so any confirmation question reaches the impostor. " +
    "Nobody reported it: the ERP's four-eyes control opened the ticket. The trail runs in time order: delivered to r.holmgaard and the Accounts Payable mailbox at 14:06; at 14:24 s.abildgaard answered it, and her reply went to anna.berg@lindqvist-medical.se, the Reply-To address; at 14:31 she entered change request CR-2026-0912 with the Latvian IBAN from the email and the email as its only source document, with no call-back; at 15:02 the control held the second approval. " +
    "The impostor now knows the change is in hand and will push for the approval or a call. Hold the payment and freeze CR-2026-0912, call the supplier on the number in the ERP (+46 8 465 004 70), tell them their mailbox is compromised, block the look-alike domain, and talk to s.abildgaard before the impostor answers her. " +
    "The signature phone number has changed against the quoted genuine signature and the ERP call-back number. " +
    "Note for finance: a Verification of Payee check (mandatory for payment providers in the euro area since 9 October 2025, and in non-euro EU states such as Denmark from 9 July 2027, Regulation (EU) 2024/886) would not save you here, and the change log shows it: the name 'Lindqvist Medical Supplies SIA' really is the holder of the Latvian account (a shell company registered with the supplier's name), so the bank's payee name check returned a match and gave false comfort.",
  indicators: [
    {
      spots: ["h2"], type: "reply_to_mismatch", weight: "required", decides: true,
      explain: "From and Return-Path are the real supplier, lindqvistmedical.se, but the Reply-To header points to lindqvist-medical.se (with a hyphen). The reading pane does not show Reply-To; pressing Reply would quietly address the answer, and any confirmation question, to the impostor.",
      proof: "Headers: Reply-To: Anna Berg <anna.berg@lindqvist-medical.se> against From and Return-Path anna.berg@lindqvistmedical.se; the genuine 7 December message in the mail search (m1) carries no Reply-To.",
    },
    {
      spots: ["h2", "w3"], type: "new_domain", weight: "required", decides: true,
      explain: "The Reply-To domain is six days old, registered by a private person, hosted far from the supplier, with no DMARC record. The supplier has used lindqvistmedical.se since 2004.",
      proof: "WHOIS lindqvist-medical.se: registered 2026-12-02, registrant private person, name servers hostinglane-dns.net; WHOIS lindqvistmedical.se: registered 2004-09-21, registrant Lindqvist Medical Supplies AB.",
    },
    {
      spots: ["e4"], type: "unusual_request", weight: "required", decides: true,
      explain: "Our records contradict the request: the supplier's account is at Varnsund Bank in Stockholm, unchanged since 2023, and a bank change needs a signed form and a call-back on the number in the ERP. The attached letter moves the money to a Latvian account (IBAN LV..., holder 'Lindqvist Medical Supplies SIA', a different legal entity from the Swedish AB), by email, three days before the run: outside that process.",
      proof: "Records: ERP vendor master, vendor 40217: Varnsund Bank AB, Stockholm; last bank change 2023-02-14; call-back number +46 8 465 004 70 (verified at onboarding); open items INV-2026-1184 and INV-2026-1201 for the run on Friday 11 December.",
    },
    {
      spots: ["s10", "s9", "a1"], type: "payment_request", accept: ["unusual_request"], weight: "required",
      explain: "A request to redirect payment of approved invoices to new bank details (named in the attached letter, a clean PDF as a file) is the core of every vendor email compromise. It is what makes this an incident, whoever sent it.",
    },
    {
      spots: ["e9"], type: "user_replied", weight: "required", followUp: true,
      explain: "Follow-up: s.abildgaard answered the message at 14:24, eighteen minutes after it reached the Accounts Payable mailbox, and pressing Reply addressed her answer to anna.berg@lindqvist-medical.se, the hidden Reply-To. The thread has left the supplier's mailbox: the impostor now writes to our clerk directly, and any question she asks there is answered by him. Same subject, same thread, the Reply-To address of header h2 as the recipient.",
      proof: "Mail search: 2026-12-08 14:24:51, s.abildgaard@farmagros.dk to anna.berg@lindqvist-medical.se, 'RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status', Sent (outbound); the message arrived at 14:06:13 (rows for r.holmgaard and ap@farmagros.dk).",
    },
    {
      spots: ["e10"], type: "user_replied", accept: ["payment_request"], weight: "required", followUp: true,
      explain: "Follow-up: she did what the email asked. At 14:31, seven minutes after her reply, s.abildgaard entered change request CR-2026-0912 with the IBAN, BIC and account holder from the email, the email as the only source document and no call-back. Only the four-eyes control stopped it reaching Friday's run. The payee name check matched because the account really belongs to a company called Lindqvist Medical Supplies SIA.",
      proof: "Records: ERP vendor master change log, CR-2026-0912: created 2026-12-08 14:31:07, requested by s.abildgaard, new value LV31 DGML 0000 4417 2093 8 (Lindqvist Medical Supplies SIA), source document the email of 14:06, call-back '-', on hold by control FIN-VM-07 at 15:02:44.",
    },
    {
      spots: ["s16", "s21"], type: "brand_inconsistency", accept: ["unexpected_thread"], weight: "bonus",
      explain: "Expert-grade detail: the signature gives +46 8 465 004 90, and so does the quoted signature below it, because whoever wrote this reply edited the quoted thread too. The genuine 7 December message in the mail search (m1) and the ERP call-back number both say +46 8 465 004 70. A call to the new number would reach the attacker, which is why a call-back always uses the number on file, never one from the message or its quoted history.",
      proof: "Signature and quoted signature Tel. +46 8 465 004 90 against +46 8 465 004 70 in the genuine message m1 and as the ERP call-back number (vendor master, vendor 40217).",
    },
    {
      spots: ["h2"], type: "lookalike_domain", weight: "bonus",
      explain: "lindqvist-medical.se differs from lindqvistmedical.se only by a hyphen: chosen so that a glance at a reply address does not notice it.",
    },
    {
      spots: ["s10"], type: "urgency", weight: "bonus",
      explain: "'Before Friday's payment run' uses the date the attacker read in our own reply to leave no time for checks.",
    },
    {
      spots: ["s1"], type: "compromised_sender", accept: ["unexpected_thread"], weight: "bonus",
      explain: "The From address is the supplier's real address, and that is the finding: Anna's mailbox is in someone else's hands. The attacker read the thread, including Rasmus's reply of 7 December 16:41 with the payment-run date, and answered from inside it. It is not a look-alike address; authentication passes because the real account sent it.",
    },
  ],
  decoys: [
    { spot: "h1", explain: "The DKIM signature d=lindqvistmedical.se verifies against the supplier's published key and is aligned, so DMARC passes: the real account sent it. Pass proves the domain, not the intent." },
    { spot: "h4", explain: "40.107.20.58 is an Exchange Online outbound server, inside spf.protection.outlook.com, which the supplier's SPF record includes. Every message from this supplier arrives this way, m1 included." },
    { spot: "h5", explain: "Return-Path is the supplier's own address, the same domain as From. Only the Reply-To was changed." },
    { spot: "s4", explain: "The external banner is on every supplier mail and says nothing here." },
  ],
  clears: [
    {
      spots: ["e3"], reason: "known_thread", accept: ["aligned_auth", "real_infrastructure"],
      explain: "The genuine 7 December request from Anna: same tenant, same outbound path, aligned authentication in our stamp, no Reply-To, the old phone number. It is the twin the reply must be compared with.",
    },
    {
      spots: ["e11"], reason: "approved_change", accept: ["usual_pattern"],
      explain: "The same clerk's other change of the day, CR-2026-0907, shows the process working: a signed vendor form as the source, a call-back on the number in the vendor master, the second approval at 11:20. It is the yardstick for CR-2026-0912, not part of the incident.",
    },
    { spots: ["h6", "h1"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for lindqvistmedical.se: the message really left the mail system of lindqvistmedical.se, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
  ],
  auth: {
    sendingIp: "40.107.20.58",
    envelopeDomain: "lindqvistmedical.se",
    fromDomain: "lindqvistmedical.se",
    dkimDomain: "lindqvistmedical.se",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "quarantine",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from EUR05-DB8-obe.outbound.protection.outlook.com (40.107.20.58)' is the hop into our tenant; the two hops below it are inside the supplier's own Microsoft 365 tenant (mapi submission from the desktop mail client). " +
      "SPF: Return-Path anna.berg@lindqvistmedical.se; TXT lindqvistmedical.se is 'include:spf.protection.outlook.com', whose record lists 40.107.0.0/16 (Exchange Online outbound): pass, aligned. " +
      "DKIM: d=lindqvistmedical.se s=selector1, key published at selector1._domainkey.lindqvistmedical.se, verifies, aligned. DMARC (RFC 9989): p=quarantine, both aligned: pass. " +
      "The Reply-To on lindqvist-medical.se is not checked by SPF, DKIM or DMARC at all: that is where the fraud sits.",
  },
  actions: {
    required: [
      "hold_payment",
      "verify_out_of_band",
      "notify_partner",
      { action: "block_sender", targets: ["lindqvist-medical.se"], wrongTargets: ["lindqvistmedical.se"] },
      { action: "contact_actor_user", targets: ["s.abildgaard@farmagros.dk"] },
      "escalate_finance",
      "purge_mailboxes",
      { action: "report_mule_account", optional: true },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["release_message", "mark_spam", "close_tune_detection", "isolate_host", "block_hash", "reset_credentials", "genuine_go_ahead"],
  },
  scope: { recipients: ["r.holmgaard@farmagros.dk", "ap@farmagros.dk"], accounts: ["s.abildgaard@farmagros.dk"], hosts: [] },
  keyTerms: ["Reply-To", "Authentication-Results-Original"],
  skills: ["Vendor email compromise", "Reply-To on a look-alike domain", "Authentication pass from a real but hijacked account", "Comparing a message with its own thread history", "Following a finance control alert back to the email and forward to the change", "Out-of-band verification of payment changes"],
  reference:
    "Vendor email compromise with bank-detail change; FBI IC3 2025 Internet Crime Report (BEC about USD 3.04 billion in reported losses). Account takeover feeding BEC: Microsoft Threat Intelligence 'From cookie theft to BEC' (Jul 2022).",
};
