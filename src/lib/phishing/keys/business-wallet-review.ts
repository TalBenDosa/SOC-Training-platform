import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "business-wallet-review",
  verdict: "legitimate",
  summary:
    "A genuine Paylio service notice: the annual business-account review that payment institutions run to keep their customer records current. What makes it look wrong is that Paylio sends these notices from paylio-notices.com, a domain it registered three weeks ago, " +
    "so the sender is new to the user, the link host is new, the certificate is a few weeks old and most reputation engines have not rated it yet (one flags it only for being new). None of that is evidence. Ownership is. " +
    "The domain lookup shows paylio-notices.com registered by Paylio Payments Europe S.A. at MarkMonitor, on Paylio's own name servers ns1 to ns3.paylio.money, with an organisation-validated certificate naming Paylio: the same fingerprints as paylio.money. " +
    "The mail left from mta-21.em.paylio.money, the server that sends Paylio's statements, the DKIM signature d=paylio-notices.com verifies and aligns with From, and DMARC passes under p=reject. " +
    "The button lands on the Paylio login on www.paylio.money, and it asks for nothing on its own. The finance register shows Rathmoy Ceramics has held a Paylio Business account since 2024. " +
    "Tell the user it is genuine, put the message back, and suggest she does the review by typing paylio.money herself if she prefers.",
  indicators: [],
  decoys: [
    { spot: "s1", explain: "A sender domain the user has not seen before, created three weeks ago. Brands add domains for notices and campaigns all the time. A new domain is a reason to look it up, not a verdict: the lookup shows Paylio owns it." },
    { spot: "s10", explain: "The button goes to go.paylio-notices.com: a three-week-old host with a certificate issued on 18 November and almost no reputation yet. Followed to the end, it lands on the Paylio login on www.paylio.money." },
    { spot: "s8", explain: "A deadline is normal for a regulatory review, and five weeks is not pressure to act before checking. A deadline alone, with nothing asked by email, is not a tell." },
    { spot: "s9", explain: "Pausing payouts until a review is done is how payment institutions enforce these reviews. The consequence is real, and it is announced well ahead." },
    { spot: "h2", explain: "The bounce domain em.paylio-notices.com is a subdomain of the new notice domain. Its SPF record only includes em.paylio.money, Paylio's own sending servers." },
    { spot: "s20", explain: "Our mail system puts this banner on every message from outside Rathmoy Ceramics. It says 'outside', not 'bad'." },
  ],
  auth: {
    sendingIp: "192.0.2.141",
    envelopeDomain: "em.paylio-notices.com",
    fromDomain: "paylio-notices.com",
    dkimDomain: "paylio-notices.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mta-21.em.paylio.money (192.0.2.141)' is the hop into Microsoft (our gateway stamp sits right above it; CIP agrees); the line below is Paylio's internal pickup. " +
      "SPF: Return-Path bounce-r7k2m9@em.paylio-notices.com; TXT em.paylio-notices.com 'include:em.paylio.money', and em.paylio.money lists 192.0.2.136/29: pass. em.paylio-notices.com and paylio-notices.com share the organisational domain: aligned (relaxed). " +
      "DKIM: d=paylio-notices.com s=pn2026, key published at pn2026._domainkey.paylio-notices.com, the signature verifies, d= equals the From domain: aligned. " +
      "DMARC (RFC 9989): _dmarc.paylio-notices.com 'p=reject'; both pass aligned: pass. Passing authentication proves the mail came from whoever controls paylio-notices.com; the domain lookup proves that is Paylio.",
  },
  actions: {
    required: ["notify_user", "release_message"],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "report_brand", "reset_credentials", "mark_spam"],
  },
  clears: [
    { spots: ["s1", "h1", "w1"], reason: "brand_owned_domain",
      explain: "Domain lookup: paylio-notices.com is registered by Paylio Payments Europe S.A. at MarkMonitor, uses ns1 to ns3.paylio.money, and its certificate names O=Paylio Payments Europe S.A. Registrant, registrar and name servers are the same as Paylio's main domain." },
    { spots: ["h3", "h5"], reason: "aligned_auth",
      explain: "The DKIM signature d=paylio-notices.com verifies against the key at pn2026._domainkey and is aligned with From; SPF passes and aligns too, and DMARC passes under p=reject." },
    { spots: ["h4", "s10"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "The mail left from mta-21.em.paylio.money (192.0.2.141), inside em.paylio.money's SPF range and the same server that writes Paylio's statements. The button redirects to www.paylio.money/business/review and on to the Paylio login, whose form posts to www.paylio.money." },
    { spots: ["e5", "e2"], reason: "consented_sender", accept: ["known_thread", "expected_by_user"],
      explain: "The finance register shows Rathmoy Ceramics has held a Paylio Business account since February 2024, owned by the reporter, and Paylio's monthly statements reach her as usual: a service notice to an account holder, not a cold message." },
  ],
  skills: ["Proving domain ownership with WHOIS and RDAP", "A new domain is not a verdict", "Following a link to its final host", "Closing a reported legitimate notice"],
  reference:
    "Brands send notices and campaigns from separate, sometimes newly registered domains to keep the reputation of their main domain apart (M3AAWG Sender Best Common Practices recommend separating mail streams); such legitimate look-alikes are a steady share of user-reported mail. " +
    "Ownership is read from the registration data (RDAP, RFC 9083): registrant, registrar and name servers, plus the organisation in the certificate. Brand is fictional.",
};
