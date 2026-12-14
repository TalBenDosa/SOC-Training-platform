import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "thank-you-cards-request",
  verdict: "legitimate",
  summary:
    "A genuine request from our CEO, Owen Stallard. On the screen it reads exactly like the gift-card scam staff are warned about: 'Are you in the office?', a train, a meeting, gift cards bought on expenses and the codes sent back by reply. The wording cannot decide it either way; the tools do. " +
    "First, our gateway's stamp (Authentication-Results from mx.google.com) shows spf=pass, dkim=pass and dmarc=pass for tollmere.co.uk: the message left Google's servers for our own Workspace users (mail-sor-f41.google.com, 209.85.220.41), signed with our own DKIM key, and there is no Reply-To, so an answer goes back to his real mailbox. " +
    "Second, the sign-in log shows his company iPhone signing in at 07:31 from the mobile network near Taunton, the same device, app and network as on the two Tuesdays before, and his calendar puts him on the 07:04 train to London with the Hallowford review and the 11:30 Brindlecote meeting. " +
    "Third, the records show he makes this request every December: the expense claims EXP-2025-0872 and EXP-2024-0617 are gift cards l.harker bought at his request and he approved, the gift policy allows up to £50 per person, and mail search holds last year's message with the same subject and the same words, sent from his account on 9 December 2025. Mail search also shows today's message went to l.harker alone. " +
    "Tell her it is genuine and that she can buy the cards and claim them on expenses with the receipts, as the policy says; a quick call to his mobile from the directory is fine if she wants it, but nothing needs blocking, purging or resetting.",
  indicators: [],
  decoys: [
    { spot: "s1", explain: "The From line shows his real address. Anyone can type that into From, so on its own it proves nothing; the passing, aligned stamp is what shows our own mail system sent it." },
    { spot: "s7", explain: "'Are you in the office?' is the classic opener of the gift-card scam, and it is also how a busy person starts a quick request. The opener cannot decide it; the stamp and the sign-in log do." },
    { spot: "s9", explain: "Being on a train before a client meeting is the scam's usual excuse for not calling. Here his calendar puts him on the 07:04 train to London with the Hallowford review after it." },
    { spot: "s10", explain: "Gift cards are what the scam asks for, because codes are cash. Real companies buy them too: the policy allows up to £50 per person, and the expense claims show the same purchase each December." },
    { spot: "s11", explain: "Codes sent by reply are exactly what an attacker wants. Here a reply goes to his real mailbox (no Reply-To, aligned stamp), and last year's claim says the codes were emailed to him the same way." },
    { spot: "s12", explain: "A promise to approve the claim is pressure in a scam. He is the budget holder and approved the last two claims, so the promise is ordinary here; it does not show who sent it." },
    { spot: "s8", explain: "A deadline before a meeting is pressure, and real requests carry it too. His calendar shows the 11:30 meeting." },
    { spot: "s19", explain: "A thank-you for named client teams sounds personal, but names can be copied from the website. The records and the stamp, not the detail, show it is his." },
    { spot: "s14", explain: "A correct name, title and company name prove nothing either way: they are public." },
    { spot: "s15", explain: "'Sent from my mobile' is common in both real and fake requests. It fits the sign-in log (his iPhone), and it cannot decide the case on its own." },
  ],
  auth: {
    sendingIp: "209.85.220.41",
    envelopeDomain: "tollmere.co.uk",
    fromDomain: "tollmere.co.uk",
    dkimDomain: "tollmere.co.uk",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "quarantine",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com' is the hop into our mail system; it is Google's own outbound server for mail our Workspace users send, so internal mail shows it too. " +
      "SPF: Return-Path owen.stallard@tollmere.co.uk; TXT 'v=spf1 include:_spf.google.com -all', and _spf.google.com lists 209.85.128.0/17, which holds 209.85.220.41: pass, and the envelope domain is the From domain, so aligned. " +
      "DKIM: d=tollmere.co.uk s=google, key published at google._domainkey.tollmere.co.uk; the signature verifies and d= is the From domain: aligned. " +
      "DMARC (RFC 9989): _dmarc.tollmere.co.uk p=quarantine; both aligned checks pass, so DMARC passes. Our gateway's Authentication-Results (mx.google.com) says the same.",
  },
  actions: {
    required: [
      { action: "genuine_go_ahead", alt: ["notify_user"] },
      { action: "verify_out_of_band", optional: true },
      { action: "confirm_with_user", optional: true },
    ],
    wrong: ["block_sender", "purge_mailboxes", "reset_credentials", "hold_payment", "warn_impersonated", "report_brand", "mark_spam", "fix_mail_filter_gap", "contact_actor_user"],
  },
  clears: [
    {
      spots: ["h1", "h2", "h3", "h4", "h5"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "Our gateway's stamp (Authentication-Results from mx.google.com) shows spf=pass, dkim=pass and dmarc=pass for tollmere.co.uk. The message came from Google's server for our own Workspace users, signed with our own DKIM key, with no Reply-To. Only our own mail system can send his address with this stamp.",
    },
    {
      spots: ["e6"], reason: "usual_pattern",
      explain: "His company iPhone (TS-IPH-007, Gmail app) signed in at 07:31 from the mobile network near Taunton, as on 24 November and 1 December: same device, app and network on his Tuesday train, twenty minutes before the message.",
    },
    {
      spots: ["e10", "e3", "e11"], reason: "expected_by_user", accept: ["approved_change", "known_thread"],
      explain: "The request is one he makes every December: l.harker bought Cartwell cards at his request in 2024 and 2025 (EXP-2024-0617, EXP-2025-0872, approved by him), last year's message in mail search has the same words and a passing stamp, and his calendar shows the train and both meetings it names. Together with the stamp, that settles it.",
    },
  ],
  skills: [
    "Reading our gateway's SPF, DKIM and DMARC results",
    "Why the same words can be real or fake",
    "Checking the sender's sign-in at send time",
    "Finding the records that explain a request",
    "Telling the user to go ahead the normal way",
  ],
  reference:
    "Gift-card requests in the CEO's name are a common form of business email compromise (FBI IC3 2025 Internet Crime Report, published April 2026), and real executives send the same kind of request for client and staff gifts. Organisation, people and brands in this case are fictional.",
};
