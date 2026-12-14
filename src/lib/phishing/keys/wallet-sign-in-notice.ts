import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "wallet-sign-in-notice",
  verdict: "legitimate",
  summary:
    "A genuine Paylio login alert. It has the same layout as the copies phishing kits make of it (green wordmark, pill button, Luxembourg footer), which is the point: the look decides nothing. " +
    "What decides is the infrastructure and the facts. It was sent by Paylio's own server mta-21.em.paylio.money (192.0.2.141, inside the em.paylio.money SPF range), signed d=paylio.money, " +
    "and passes DMARC aligned under p=reject. Its links go through Paylio's own click-tracking host and end on www.paylio.money. " +
    "And the login it reports is ours: s.roth's replacement phone enrolled at 07:41 (device record MV-MOB-0447), the Paylio app was installed at 07:52, and the same phone opened a connection to api.paylio.money through our web proxy at 08:04, the minute in the alert. The mail followed a minute later. " +
    "Paylio's own login history, opened by typing paylio.money, ties it by value: the 08:04:09 login is a Samsung SM-A566B (the model in the device record) from 198.51.100.214 (our own egress address, in the proxy source line), and every other login in 90 days is his old SM-A546B or his browser from the same address.",
  indicators: [],
  decoys: [
    { spot: "s17", explain: "The footer links are genuine paylio.money pages, and a copied phishing mail keeps them too. Footer links decide nothing either way; the sending infrastructure and the device records do." },
    { spot: "s12", explain: "'Change your password right away' is standard wording in a real alert; it is conditional ('if it wasn't you') and the facts say it was him." },
    { spot: "s13", explain: "The button goes through click.paylio.money, Paylio's own tracking host, and lands on www.paylio.money. A redirect on the brand's own domain is normal." },
    { spot: "s7", explain: "'A device we haven't seen before' is true: it is the replacement phone enrolled this morning." },
    { spot: "s8", explain: "An approximate city is all an alert can give, and Zurich fits a Swiss retailer's treasury team. The device record and the proxy rows decide, not the city." },
    { spot: "h2", explain: "The Return-Path is a per-message bounce address on em.paylio.money. It differs from From by design; em.paylio.money is under paylio.money, so SPF is aligned (relaxed)." },
    { spot: "h4", explain: "192.0.2.141 is Paylio's own sending server, listed in TXT em.paylio.money (192.0.2.136/29), with matching reverse DNS. The same servers sent Treasury's earlier Paylio mail." },
    { spot: "s21", explain: "The external banner is on every outside message, genuine ones included." },
  ],
  auth: {
    sendingIp: "192.0.2.141",
    envelopeDomain: "em.paylio.money",
    fromDomain: "paylio.money",
    dkimDomain: "paylio.money",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mta-21.em.paylio.money (192.0.2.141)' is the hop into our gateway (CIP 192.0.2.141); below it is Paylio's internal notifier (10.62.4.14). " +
      "SPF: Return-Path bounce-q8f2k1@em.paylio.money; TXT em.paylio.money 'v=spf1 ip4:192.0.2.136/29 -all' covers .141: pass; em.paylio.money and paylio.money share the organisational domain: aligned. " +
      "DKIM: d=paylio.money s=pl2026, key published at pl2026._domainkey.paylio.money, signature verifies: aligned. " +
      "DMARC (RFC 9989): _dmarc.paylio.money 'p=reject'; both aligned checks pass: pass. A copy with the same look can pass SPF, DKIM and DMARC only for its own look-alike domain, never for paylio.money.",
  },
  actions: {
    required: ["notify_user"],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "reset_credentials", "isolate_host"],
  },
  clears: [
    { spots: ["h3", "h2", "h5"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "The signature is d=paylio.money and the Return-Path is on em.paylio.money, both aligned with From; DMARC passes under p=reject." },
    { spots: ["h4", "s13"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "192.0.2.141 is Paylio's own sending server (inside the em.paylio.money SPF range, matching reverse DNS), and the button ends on www.paylio.money through Paylio's own tracking host." },
    { spots: ["s9", "s7", "e2", "e3"], reason: "expected_by_user",
      explain: "The login it reports is the user's own: the replacement phone enrolled that morning (device record MV-MOB-0447), got the Paylio app from the managed store, and its tunnel to api.paylio.money through our proxy opens at 08:04, the minute in the alert. The app pins its certificate, so the proxy sees only the host and the byte counts, not the request." },
    { spots: ["e4"], reason: "sender_portal_confirms", accept: ["usual_pattern", "expected_by_user"],
      explain: "Paylio's own login history, reached by typing paylio.money rather than through the mail, shows the 08:04:09 login: Samsung SM-A566B, the model of the replacement phone in the device record, from 198.51.100.214, the address our managed devices leave through. Earlier logins are his old SM-A546B and his browser from the same address, and no login came from anywhere else." },
  ],
  // R7 playtest: the light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: [], hosts: [] },
  skills: ["Recognising a brand's real mail", "Aligned DKIM and SPF on a mail subdomain", "Correlating an alert with device records", "Click-tracking hosts on the brand's own domain"],
  reference:
    "Genuine new-device login alerts are among the most reported legitimate mails in a reported-phish queue; validating them by sending infrastructure and by correlation with device and proxy records follows NIST SP 800-61r3 triage guidance. Brand is fictional.",
};
