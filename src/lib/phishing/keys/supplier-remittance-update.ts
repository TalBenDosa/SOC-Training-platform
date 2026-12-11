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
      spots: ["s10", "s13"], type: "payment_request", weight: "required",
      explain: "A request to redirect payment of approved invoices to new bank details is the core of every BEC fraud. It is what makes this an incident, whoever sent it.",
    },
    {
      spots: ["s9", "s11", "s12", "e4"], type: "unusual_request", weight: "required",
      explain: "Our supplier-change procedure needs a signed form and a call-back on the number already in the ERP. A Swedish supplier moving to a Latvian bank, under the account name 'LMS Trading SIA', breaks the pattern of every earlier message from this supplier in the mail search.",
      proof: "ERP vendor master: account at Varnsund Bank AB in Stockholm, last bank change 2023-02-14; the earlier messages in the mail search never mention a new bank.",
    },
    {
      spots: ["s5", "h2"], type: "reply_to_mismatch", weight: "required",
      explain: "From is the real supplier, but Reply-To points to lindqvist-medical.se (with a hyphen). Pressing Reply would send the answer to the attacker. The mail client does not show Reply-To until you reply.",
      proof: "Headers: Reply-To: anna.berg@lindqvist-medical.se; the genuine 7 December message in the mail search (open it) carries no Reply-To.",
    },
    {
      spots: ["s5", "h2"], type: "new_domain", weight: "required",
      explain: "The Reply-To domain is six days old, registered privately, hosted far from the supplier, with no DMARC record.",
      proof: "WHOIS lindqvist-medical.se: registered 2026-12-02; real domain lindqvistmedical.se: 2004.",
    },
    {
      spots: ["s16", "e4"], type: "brand_inconsistency", weight: "bonus",
      explain: "The new signature gives +46 8 465 004 90. The quoted signature from yesterday and the ERP both say +46 8 465 004 70: a call to the new number would reach the attacker.",
      proof: "Signature Tel. +46 8 465 004 90 against +46 8 465 004 70 in the quoted thread, in the genuine 7 December message and as the ERP call-back number.",
    },
    {
      spots: ["s5", "h2"], type: "lookalike_domain", weight: "bonus",
      explain: "lindqvist-medical.se differs from lindqvistmedical.se only by a hyphen.",
    },
    {
      spots: ["s10"], type: "urgency", weight: "bonus",
      explain: "'Before Friday's payment run' uses the date the attacker read in our own reply to leave no time for checks.",
    },
  ],
  decoys: [
    { spot: "e3", explain: "The genuine 7 December request from Anna: same account, same tenant, no Reply-To, the old phone number. It is the yardstick for the reply, not evidence against it." },
    { spot: "s1", explain: "The From address is the real supplier address. Flagging it as a look-alike is wrong: the account itself is compromised." },
    { spot: "h1", explain: "The DKIM signature d=lindqvistmedical.se verifies against the supplier's published key and is aligned, so DMARC passes: the real account sent it. Pass proves the domain, not the intent." },
    { spot: "h4", explain: "40.107.20.58 is an Exchange Online outbound server, inside spf.protection.outlook.com, which the supplier's SPF record includes. Every message from this supplier arrives this way." },
    { spot: "h5", explain: "Return-Path is the supplier's own address, the same domain as From. Only the Reply-To was changed." },
    { spot: "a1", explain: "The PDF is clean: no script, no links. The fraud is in the bank details it repeats, not in the file." },
    { spot: "s4", explain: "The external banner is on every supplier mail and says nothing here." },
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
      { action: "block_sender", targets: ["lindqvist-medical.se"], wrongTargets: ["lindqvistmedical.se", "anna.berg@lindqvistmedical.se"] },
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
