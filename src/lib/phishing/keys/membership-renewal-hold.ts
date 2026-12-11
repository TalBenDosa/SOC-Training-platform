import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "membership-renewal-hold",
  verdict: "malicious",
  summary:
    "Exact-domain spoofing of Cartwell. The message looks exactly like Cartwell's mail (dark top bar, orange rect button, Leeds footer) and the From address really is membership@cartwell.co.uk, " +
    "which is why the user trusts it. But it was not sent by Cartwell: it came from a bulk server of trivanto-mail.com in Moldova, with that domain in the Return-Path, and without a DKIM signature. " +
    "SPF passes only for trivanto-mail.com, which is not aligned with cartwell.co.uk, and there is no DKIM, so DMARC fails; Cartwell publishes p=quarantine, and our filter did exactly what the brand asked. " +
    "Both links go to plusrenew-uk.com (two days old), which asks for the Cartwell password and the card. The genuine receipt in the mail search even shows the membership was renewed on 9 November. Do not release it; keep all 31 copies in quarantine (none reached a mailbox), block the sender and the payment site, and tell the two requesters why.",
  indicators: [
    {
      spots: ["h5"], type: "sending_software", weight: "bonus",
      explain: "The Message-ID was written by mta2.trivanto-mail.com. Genuine Cartwell mail carries Message-IDs from Cartwell's own senders (the November receipt: @mx-out6.cartwell.co.uk).",
      proof: "Message-ID header against the earlier genuine message in the mail search (open it).",
    },
    {
      spots: ["h1", "s1", "h4"], type: "dmarc_fail", accept: ["dkim_fail"], weight: "required",
      explain: "DMARC asks: did SPF or DKIM pass for a domain aligned with From? Here neither did, so the real cartwell.co.uk never sent this. Cartwell's p=quarantine told our gateway to hold it.",
      proof: "Worksheet: SPF pass only for trivanto-mail.com (unaligned), no DKIM-Signature, _dmarc.cartwell.co.uk p=quarantine: DMARC fail.",
    },
    {
      spots: ["h2"], type: "return_path_mismatch", weight: "required",
      explain: "The envelope sender is bounce-71k3@trivanto-mail.com, a domain with no relation to Cartwell. The From line is only text the sender typed; the envelope shows who really sent it.",
      proof: "Return-Path header; WHOIS trivanto-mail.com registered 2026-11-19.",
    },
    {
      spots: ["s11", "s10"], type: "link_text_mismatch", weight: "required",
      explain: "The text shows cartwell.co.uk/plus; the real target is plusrenew-uk.com.",
    },
    {
      spots: ["s10", "s11"], type: "new_domain", weight: "required",
      explain: "The payment page lives on a domain registered two days before the mail.",
      proof: "WHOIS plusrenew-uk.com 2026-12-06; certificate and CT 2026-12-06.",
    },
    {
      spots: ["h3", "h2", "h5"], type: "bad_reputation", weight: "bonus",
      explain: "Intel already lists the sending address: it has sent mail under the From domains of dozens of unrelated organisations, which no single sender is entitled to do, and it is not in Cartwell's SPF range (192.0.2.160/28).",
      proof: "IP tool: Northwatch malicious, Arclight suspicious; _spf.cartwell.co.uk lists 192.0.2.160/28 only.",
    },
    {
      spots: ["s9"], type: "urgency", weight: "bonus",
      explain: "A short deadline (10 December) to keep benefits.",
    },
    {
      spots: ["s8", "s10"], type: "payment_request", weight: "bonus",
      explain: "The goal is the card and the account password.",
      proof: "URL tool: login form, then card number, expiry, CVV and billing postcode.",
    },
    {
      spots: ["s8", "s5"], type: "unusual_request", weight: "bonus",
      explain: "The membership was already renewed: the genuine receipt of 9 November in the mail search says Cartwell charged GBP 89.00 for the membership year from 9 November 2026. A renewal that 'did not go through' a month later does not fit the account's own history.",
      proof: "Mail search: open the 9 November receipt from membership@cartwell.co.uk (mx-out6.cartwell.co.uk, d=cartwell.co.uk).",
    },
    {
      spots: ["s6"], type: "generic_greeting", weight: "bonus",
      explain: "Cartwell's real mails use the account name; the spoof does not know it.",
    },
  ],
  decoys: [
    { spot: "e3", explain: "The genuine November receipt from Cartwell: open it and compare. It came from mx-out6.cartwell.co.uk (192.0.2.166), signed d=cartwell.co.uk s=cw2026. That is the yardstick; the held message has neither." },
    { spot: "s13", explain: "'Your orders' goes to the genuine Cartwell sign-in on www.cartwell.co.uk. Exact-domain spoofs keep the real footer links, so they look right on hover." },
    { spot: "s4", explain: "The wordmark is right. Exact-domain spoofs copy the real template perfectly; that is why the user asked for a release." },
    { spot: "s7", explain: "Tollmere really has a Cartwell Plus business membership. The attacker did not know that: the same text went to 31 people, and many companies use the marketplace." },
    { spot: "s17", explain: "Cartwell's real footer address, copied." },
    { spot: "s16", explain: "The 'replies are not read' line is copied from real Cartwell mail. It proves nothing either way; it only discourages the user from replying and asking." },
  ],
  auth: {
    sendingIp: "203.0.113.94",
    envelopeDomain: "trivanto-mail.com",
    fromDomain: "cartwell.co.uk",
    dkimDomain: "none",
    spfAuthorizes: true,
    dkimValid: false,
    spfAligned: false,
    dkimAligned: false,
    dmarcPolicy: "quarantine",
    dmarcResult: "fail",
    explain:
      "Sending IP: 'Received: from mta2.trivanto-mail.com (203.0.113.94)' is the hop into our gateway (also CIP). " +
      "SPF: Return-Path bounce-71k3@trivanto-mail.com; TXT trivanto-mail.com 'v=spf1 ip4:203.0.113.94 ip4:203.0.113.95 -all': pass, but trivanto-mail.com is not cartwell.co.uk: not aligned. " +
      "DKIM: there is no DKIM-Signature header (Cartwell's real mail is signed d=cartwell.co.uk s=cw2026). " +
      "DMARC (RFC 9989): _dmarc.cartwell.co.uk 'p=quarantine'; no aligned pass: fail, so the message went to quarantine as the policy asks. Releasing it would override the brand's own instruction.",
  },
  actions: {
    required: ["block_url", "block_sender", "notify_user"],
    wrong: ["release_message", "mark_spam"],
  },
  authDecisive: true,
  skills: ["Exact-domain spoofing and DMARC", "Return-Path versus From", "Deciding on quarantine release requests", "Comparing with the brand's real sending infrastructure"],
  reference:
    "Exact-domain spoofing of brands with DMARC at p=quarantine or p=none, and the risk of user-requested quarantine releases (Microsoft Defender for Office 365 guidance on spoof intelligence and quarantine release; M3AAWG and Valimail DMARC adoption reports 2024 and 2025). Brand is fictional.",
};
