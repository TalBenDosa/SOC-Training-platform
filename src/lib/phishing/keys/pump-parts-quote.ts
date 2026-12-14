import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "pump-parts-quote",
  verdict: "legitimate",
  summary:
    "The alert is true and the payment is ours. A maintenance planner paid an approved purchase order with her purchasing card in the web shop of a supplier we have bought from since 2014, which renamed itself from Dornveld Technics to Pumvara on 1 December and moved to a domain registered on 17 November. " +
    "The DLP rule fires on a card number sent to any host in the Newly Registered Domains category, so the same purchase on the old shop in October raised nothing (proxy row of 13 October), and today's raised an alert. Nothing about the domain's age decides it; the rows do. " +
    "Ownership: the .eu WHOIS hides the registrant, but pumvara.eu and dornveld-technics.nl (registered 2010) sit at the same registrar on the same name servers, both DKIM selectors are CNAMEs into the same Microsoft 365 tenant (dornveldtechnics.onmicrosoft.com), and the old website answers with a 301 to www.pumvara.eu, which she checked herself at 09:52 before paying. The supplier announced the new name and domains on 23 November from its old domain (aligned DKIM, p=quarantine, in mail search), and our accounts payable team verified the change by a call-back to the number on file and recorded it in the vendor master on 24 November. " +
    "The message itself answers her own quote request of 3 December, passes SPF, DKIM and DMARC aligned for pumvara.eu, and the quote matches the PO line for line. " +
    "The decisive join is on the money: the DLP alert at 10:14:36 (card ending 4417), PO-2026-1187 approved at 10:06 for EUR 1,564.90 with that card, and the issuer's authorisation at 10:14:55 for the same amount, approved by her in the issuer app, paid to acquirer merchant ID 490118273354, the same merchant account that took her October payment as DORNVELD TECHNICS BV. A collection page would have no reason to charge the card at the supplier's own merchant account. " +
    "Close the alert as an expected business transaction and tell her; nothing to block, reset or cancel.",
  indicators: [],
  decoys: [
    { spot: "e13", explain: "The card number really did go to a newly registered host, which is exactly what the rule is written to catch. On the supplier's own shop, paying an approved order with the purchasing card, it is the expected use of that card; the issuer row 19 seconds later shows where the money went." },
    { spot: "e16", explain: "The alert is accurate: one card number, ending 4417, in a POST to shop.pumvara.eu. An alert says what crossed the proxy, not whether it was wrong. The PO, the vendor master and the issuer rows answer that." },
    { spot: "w1", explain: "pumvara.eu is three weeks old and the .eu WHOIS does not show the registrant. New is not the same as foreign: the name servers, the DKIM tenant and the 301 from the 2010 domain tie it to the supplier we know." },
    { spot: "e12", explain: "The proxy files the shop under Newly Registered Domains because of its age alone. She opened the quote link from the supplier's reply to her own request." },
    { spot: "s1", explain: "A sender address on a domain we had never seen before December. The supplier announced it on 23 November from its old, long-standing domain, and the vendor master records it since 24 November after a call-back." },
    { spot: "s8", explain: "'Paid today, leaves tonight' and a validity date are ordinary sales terms for parts in stock, and they answer her own deadline (the line 3 stop on 14 December). The message also offers an invoice at 30 days instead, which a payment grab would not." },
  ],
  auth: {
    sendingIp: "40.107.105.92",
    envelopeDomain: "pumvara.eu",
    fromDomain: "pumvara.eu",
    dkimDomain: "pumvara.eu",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from EUR03-AM7-obe.outbound.protection.outlook.com (40.107.105.92)' is the hop into our Exchange Online (our stamp sits right above it; CIP:40.107.105.92 in X-Forefront-Antispam-Report). The hops below it are the supplier's own Microsoft 365 tenant. " +
      "Envelope: Return-Path r.kamphorst@pumvara.eu; the SPF record of pumvara.eu is 'include:spf.protection.outlook.com -all', and 40.107.0.0/16 in that include authorises the IP. Same domain as From, so SPF counts for DMARC. " +
      "DKIM: one DKIM-Signature, d=pumvara.eu s=selector1. selector1._domainkey.pumvara.eu is a CNAME to selector1-pumvara-eu._domainkey.dornveldtechnics.r-v1.dkim.mail.microsoft, where the key is published, and the signature verifies (our stamp: dkim=pass header.d=pumvara.eu). The ARC-Message-Signature by microsoft.com is the sending tenant's ARC set, not a DKIM signature. " +
      "DMARC (RFC 9989): _dmarc.pumvara.eu publishes p=none, a monitoring policy that is common on a domain set up weeks ago; both identifiers pass and align, so DMARC passes. The policy only says what a receiver should do on a failure; there is none here.",
  },
  actions: {
    required: ["notify_user", "close_tune_detection", { action: "verify_out_of_band", optional: true }],
    wrong: ["block_url", "block_sender", "purge_mailboxes", "call_bank_known_number", "hold_payment", "escalate_finance", "reset_credentials", "notify_partner", "report_brand", "isolate_host", "block_ip"],
  },
  clears: [
    {
      spots: ["h1", "h2", "h3"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "SPF passes for pumvara.eu from 40.107.105.92 (an Exchange Online outbound relay, inside spf.protection.outlook.com), DKIM d=pumvara.eu verifies and aligns, and DMARC passes. On its own that proves only that the domain's owner sent it; the next two checks prove who the owner is.",
    },
    {
      spots: ["w1", "w3", "s15", "e10"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "pumvara.eu (2026-11-17) and dornveld-technics.nl (2010-03-02) share the registrar Lekstroom Hosting B.V., the name servers ns1 and ns2.lekstroom-dns.nl and the web server 198.51.100.243. The DKIM selectors of both domains are CNAMEs into the same Microsoft 365 tenant, dornveldtechnics.onmicrosoft.com: only the tenant's administrator can add a domain and publish its key there. The old site answers with a 301 to www.pumvara.eu (URLs tool, and her own proxy row at 09:52:08).",
    },
    {
      spots: ["e17", "e19", "e20", "e18", "e3", "e4", "e8"], reason: "expected_by_user", accept: ["approved_change", "known_thread", "usual_pattern"],
      explain: "She asked for this quote on 3 December (sent row) and raised PO-2026-1187, approved by her manager at 10:06 for EUR 1,564.90 with card 4417. The issuer authorised exactly that amount at 10:14:55 after she approved the 3-D Secure challenge on her own phone, to acquirer merchant ID 490118273354, the same merchant account as her October payment to DORNVELD TECHNICS BV (proxy row of 13 October: the same checkout path on the old shop). The name and domain change came from the supplier's old domain on 23 November and was verified by call-back and approved in the vendor master on 24 November.",
    },
  ],
  scope: {
    recipients: [], accounts: [], hosts: [],
    optional: { recipients: ["s.dewaele@kortbeke.be", "j.vanacker@kortbeke.be"] },
  },
  keyTerms: ["Acquirer merchant ID", "CNAME"],
  skills: [
    "Working a DLP alert to the business record that explains it",
    "Supplier name and domain change: proving ownership without a WHOIS registrant (name servers, DKIM tenant, redirect from the old domain)",
    "Joining a proxy POST, a purchase order and a card authorisation on time, amount and merchant ID",
    "Why 'newly registered domain' and 'card data sent' are not a verdict",
    "Closing a true alert as an expected business transaction",
  ],
  reference:
    "Supplier rebrands and domain moves are the usual pretext of vendor email compromise (FBI IC3 PSA I-091124-PSA, 'Business Email Compromise: The $55 Billion Scam', 11 September 2024), which is why the proof sits in what an attacker cannot copy: the vendor master call-back, the sending tenant and the acquirer's merchant account. " +
    "Proxy DLP rules for card numbers (PCI DSS v4.0.1 requirement 12.5.2 asks an entity to know every flow of account data) and newly registered domain categories in secure web gateways generate true alerts on legitimate purchases whenever a known merchant moves to a new domain. Organisation, supplier and people are fictional.",
};
