import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "supplier-remittance-update",
  verdict: "malicious",
  summary:
    "Vendor email compromise. The message really comes from the supplier's Microsoft 365 account: SPF, DKIM and DMARC pass and align for lindqvistmedical.se, and it sits in a genuine " +
    "invoice thread. That is exactly why it is dangerous. The request moves EUR 86,420.00 from the supplier's long-standing Swedish account to a Latvian account in another company's name, " +
    "by email, three days before the payment run. Replies are steered to lindqvist-medical.se, registered on 2 December, so any confirmation question would reach the impostor. " +
    "The signature phone number has changed against the quoted genuine signature and the ERP call-back number. Do not change the master data; hold the payment, call the supplier on the number in the ERP (+46 8 465 004 70) and tell them their mailbox is compromised. " +
    "Note for finance: a Verification of Payee check (mandatory for payment providers in the euro area since 9 October 2025, and in non-euro EU states such as Denmark from 9 July 2027, Regulation (EU) 2024/886) would not save you here: the name 'LMS Trading SIA' really is the holder of the Latvian account, so it returns a match and gives false comfort.",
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
      explain: "Our records contradict the request: the supplier's account is at Varnsund Bank in Stockholm, unchanged since 2023, and a bank change needs a signed form and a call-back on the number in the ERP. A move to a Latvian account in another company's name, by email, three days before the run, is outside that process.",
      proof: "Records: ERP vendor master, vendor 40217: Varnsund Bank AB, Stockholm; last bank change 2023-02-14; call-back number +46 8 465 004 70 (verified at onboarding); open items INV-2026-1184 and INV-2026-1201 for the run on Friday 11 December.",
    },
    {
      spots: ["s10", "s13", "s11", "s12", "s9"], type: "payment_request", accept: ["unusual_request"], weight: "required",
      explain: "A request to redirect payment of approved invoices to new bank details, under another account holder's name, is the core of every vendor email compromise. It is what makes this an incident, whoever sent it.",
    },
    {
      spots: ["s16"], type: "brand_inconsistency", weight: "bonus",
      explain: "Expert-grade detail: the new signature gives +46 8 465 004 90. The quoted signature from yesterday, the genuine 7 December message and the ERP call-back number all say +46 8 465 004 70. A call to the new number would reach the attacker, which is why a call-back always uses the number on file.",
      proof: "Signature Tel. +46 8 465 004 90 against +46 8 465 004 70 in the quoted thread (s21), in m1 and as the ERP call-back number.",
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
    { spot: "a1", explain: "The PDF is clean: no script, no links. The fraud is in the bank details it repeats, not in the file." },
    { spot: "s4", explain: "The external banner is on every supplier mail and says nothing here." },
    { spot: "s21", explain: "The quoted signature of the genuine 7 December message, with the number on file. It is the yardstick for the new signature, not evidence against the thread." },
  ],
  clears: [
    {
      spots: ["e3"], reason: "known_thread", accept: ["aligned_auth", "real_infrastructure"],
      explain: "The genuine 7 December request from Anna: same tenant, same outbound path, aligned authentication in our stamp, no Reply-To, the old phone number. It is the twin the reply must be compared with.",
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
      "escalate_finance",
      "purge_mailboxes",
      "notify_user",
    ],
    wrong: ["release_message", "mark_spam", "isolate_host", "block_hash", "reset_credentials"],
  },
  scope: { recipients: ["r.holmgaard@farmagros.dk", "ap@farmagros.dk"], accounts: [], hosts: [] },
  skills: ["Vendor email compromise", "Reply-To on a look-alike domain", "Authentication pass from a real but hijacked account", "Comparing a message with its own thread history", "Out-of-band verification of payment changes"],
  reference:
    "Vendor email compromise with bank-detail change; FBI IC3 2025 Internet Crime Report (BEC about USD 3.04 billion in reported losses). Account takeover feeding BEC: Microsoft Threat Intelligence 'From cookie theft to BEC' (Jul 2022).",
};
