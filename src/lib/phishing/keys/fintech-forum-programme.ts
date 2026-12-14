import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "fintech-forum-programme",
  verdict: "legitimate",
  summary:
    "A genuine conference newsletter from an organiser the reporter registered with last year. It is sent through an email service provider, Sendrift, and it fails SPF: " +
    "the bounce address is on alpinefintechforum.ch itself, and the organiser never added Sendrift to that domain's SPF record, so Sendrift's server 198.51.100.206 is not authorised. " +
    "That is a configuration gap at the sender, not an attack: the mail carries the organiser's own DKIM signature (d=alpinefintechforum.ch, key published, verifies), which is aligned with From, " +
    "so DMARC passes under the organiser's p=quarantine policy. Every link goes " +
    "through the organiser's own click-tracking host and ends on alpinefintechforum.ch, a domain registered in 2016. The external banner, " +
    "the long encoded links and the early-bird deadline are normal for marketing mail. Tell the user it is fine and close the report. One engine notes spam reports about other senders on the sending address 198.51.100.206: it is a shared sending pool of the forum's email service provider, which carries mail for many senders. A note on a shared pool says nothing about this message.",
  indicators: [],
  decoys: [
    { spot: "s4", explain: "Our transport rule puts this banner on every outside message. It says 'outside', not 'bad'." },
    { spot: "s11", explain: "The long click.alpinefintechforum.ch link is the organiser's own tracking subdomain, answered by its email provider's click server (Server: sendrift-click). The URL tool shows it ends on the organiser's registration page." },
    { spot: "s10", explain: "Same tracking redirector; it lands on the organiser's programme page." },
    { spot: "s12", explain: "An early-bird date is a normal sales deadline. Pressure alone, with no request for credentials or a payment change, is not a tell." },
    { spot: "h4", explain: "SPF fails here: the envelope domain alpinefintechforum.ch only authorises the organiser's own servers (198.51.100.64/30 and .70), not the provider's 198.51.100.206. " +
        "A failed SPF check is not a verdict. DMARC needs only one aligned pass, and the organiser's DKIM signature gives it. The organiser should add Sendrift to its SPF record; we have nothing to do." },
    { spot: "h5", explain: "The mail entered from mta206.sendrift.net, an email service provider, not from the organiser. That is how almost all newsletters are sent; the provider's own SPF record lists this address." },
  ],
  auth: {
    sendingIp: "198.51.100.206",
    envelopeDomain: "alpinefintechforum.ch",
    fromDomain: "alpinefintechforum.ch",
    dkimDomain: "alpinefintechforum.ch",
    spfAuthorizes: false,
    dkimValid: true,
    spfAligned: false,
    dkimAligned: true,
    dmarcPolicy: "quarantine",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mta206.sendrift.net (198.51.100.206)' is the hop into Microsoft (our gateway stamp sits right above it); the line below is Sendrift's internal pickup. " +
      "SPF: Return-Path bounces+7731-...@alpinefintechforum.ch, so SPF is checked against alpinefintechforum.ch: 'v=spf1 ip4:198.51.100.64/30 ip4:198.51.100.70 -all'. 198.51.100.206 is not in it: fail. The envelope domain matches From, but a failing SPF never counts for DMARC, so 'SPF passes and aligns' is No. " +
      "DKIM: the first signature is d=alpinefintechforum.ch s=sr1; the key is published at sr1._domainkey.alpinefintechforum.ch and the signature verifies; d= equals the From domain (aligned). The second signature (d=sendrift.net) also verifies but is not aligned and does not count for DMARC. " +
      "DMARC (RFC 9989): _dmarc.alpinefintechforum.ch p=quarantine; SPF failed but DKIM passed aligned, and one aligned pass is enough: DMARC passes and the policy is never applied. " +
      "Exchange Online does not reject on an SPF hard fail by itself when DMARC passes, which is why the mail was delivered.",
  },
  actions: {
    required: ["notify_user"],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "reset_credentials", "isolate_host"],
  },
  authDecisive: true,
  clears: [
    { spots: ["h1", "h6"], reason: "aligned_auth",
      explain: "The organiser's own DKIM signature (d=alpinefintechforum.ch) verifies against the key published at sr1._domainkey and is aligned with From, so DMARC passes even though SPF fails." },
    { spots: ["s10", "s11", "w1"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "The links go through the organiser's own click-tracking host and end on alpinefintechforum.ch, a domain registered in 2016 that also hosts the registration and checkout pages." },
    { spots: ["s9", "e4", "e2", "e3"], reason: "consented_sender", accept: ["known_thread"],
      explain: "The reporter and 13 colleagues attended the 2026 forum (Procurement register, PO-2026-0311), and the same sender has written roughly once a month since: a newsletter from a registration, not a cold lure. The 14 recipients today are exactly the 14 attendees." },
  ],
  scope: { recipients: [], accounts: [], hosts: [], optional: { recipients: ["l.marbach@ek-lindenau.ch", "m.gisler@ek-lindenau.ch", "r.ammann@ek-lindenau.ch", "t.kaufmann@ek-lindenau.ch", "b.zurfluh@ek-lindenau.ch", "l.odermatt@ek-lindenau.ch", "s.inderbitzin@ek-lindenau.ch", "c.rohrer@ek-lindenau.ch", "f.betschart@ek-lindenau.ch", "n.waser@ek-lindenau.ch", "d.amstutz@ek-lindenau.ch", "k.bucher@ek-lindenau.ch", "j.fassbind@ek-lindenau.ch", "a.mettler@ek-lindenau.ch"] } },
  keyTerms: ["List-Unsubscribe"],
  skills: ["Click-tracking redirectors", "DKIM alignment with an email service provider", "SPF fail on a legitimate sender", "Bulk complaint level", "Closing a reported legitimate mail"],
  reference:
    "Legitimate marketing mail sent through an email service provider (click tracking, VERP bounce domain, double DKIM signature, List-Unsubscribe one-click per RFC 8058). Over-reporting of such mail is a large share of every reported-phish queue.",
};
