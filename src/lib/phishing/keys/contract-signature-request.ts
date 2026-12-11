import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "contract-signature-request",
  verdict: "legitimate",
  summary:
    "A genuine e-signature request from Inkpath for a contract Trekvault expects. Everything that looks alarming is how e-signature services work: the display name says 'via Inkpath', " +
    "the Reply-To is the customer's own address so that replies reach a person, the link is a long single-use token, and the envelope is protected by an access code that the sender gives by phone. " +
    "The mail comes from Inkpath's own server (198.51.100.179, inside the mail.inkpath.net SPF range), is DKIM-signed by inkpath.net and passes DMARC under p=reject; the link ends on app.inkpath.net, " +
    "which asks for the access code and nothing else. The correlation settles it: on 1 December Talverra's procurement team wrote to t.mokoena that the 2027 renewal would come through Inkpath with the code by phone, " +
    "the Reply-To is that same established address on a 2011 domain, Talverra is a customer whose contract ends this month, and the call is in her calendar at 10:30. Tell her it is genuine and to take the code on the call. No separate call-back is needed: her scheduled call with Talverra is that out-of-band check.",
  indicators: [],
  decoys: [
    { spot: "s2", explain: "The Reply-To differs from the From address by design: e-signature services send from their own domain and set Reply-To to the person who sent the envelope. procurement@talverra.eu is the address of the existing thread, on a domain from 2011." },
    { spot: "s1", explain: "'Talverra Procurement via Inkpath' is the standard display name of the service. The address behind it is Inkpath's own domain, which passes DMARC." },
    { spot: "s8", explain: "An access code given separately is a security feature the sender chose. It protects the document; Inkpath never sends the code itself, and Talverra told t.mokoena in advance it would come by phone." },
    { spot: "s9", explain: "The long link is a single-use envelope token on app.inkpath.net. It ends on Inkpath's access-code page, which asks for no password." },
    { spot: "s11", explain: "An expiry date is normal on signing requests. A deadline only matters when it pushes you to give something away." },
    { spot: "s13", explain: "'Do not share this email' is Inkpath's standard footer: the link plus the code would let someone else sign." },
    { spot: "s16", explain: "'Report this email' goes to Inkpath's own reporting form on inkpath.net, with the envelope ID filled in. It is safe and useful when an envelope is unwanted." },
    { spot: "h2", explain: "Reply-To is not checked by SPF, DKIM or DMARC. Judge it by where it points: an established customer address that already wrote about this signing." },
    { spot: "h4", explain: "The Return-Path is a per-envelope bounce address on mail.inkpath.net, the same organisational domain as the From address, so SPF is aligned." },
  ],
  auth: {
    sendingIp: "198.51.100.179",
    envelopeDomain: "mail.inkpath.net",
    fromDomain: "inkpath.net",
    dkimDomain: "inkpath.net",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: the hop into Google is 'Received: from mta-03.mail.inkpath.net (mta-03.mail.inkpath.net. [198.51.100.179]) by mx.google.com'; the hop below it is Inkpath's internal mailer (10.48.6.12). " +
      "SPF: Return-Path bounce-7f3c9a2e@mail.inkpath.net; TXT mail.inkpath.net is 'v=spf1 ip4:198.51.100.176/29 -all', which holds .179: pass; mail.inkpath.net shares the organisational domain inkpath.net with the From address: aligned (relaxed). " +
      "DKIM: d=inkpath.net s=ip2026, key published at ip2026._domainkey.inkpath.net, verifies, same domain as From: aligned. " +
      "DMARC (RFC 9989): _dmarc.inkpath.net p=reject; both checks pass aligned: pass. Authentication proves Inkpath sent it. Whether the envelope is expected is decided by the thread history, the CRM and the calendar.",
  },
  actions: {
    required: ["notify_user"],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "reset_credentials", "isolate_host"],
  },
  clears: [
    { spots: ["h1", "h4", "h6"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "Inkpath's DKIM signature (d=inkpath.net) and the Return-Path on mail.inkpath.net both align with the From domain; DMARC passes under p=reject." },
    { spots: ["h2", "s2", "s10", "e2", "e4"], reason: "known_thread", accept: ["expected_by_user"],
      explain: "The Reply-To and the sender's note match the 1 December mail from Talverra procurement, an established customer address on a 2011 domain, which announced this renewal through Inkpath." },
    { spots: ["s8", "e3"], reason: "expected_by_user", accept: ["known_thread"],
      explain: "The access code by phone was announced in advance, and the call is in the user's calendar. The code protects the envelope; Inkpath never sends it." },
    { spots: ["s9", "h3"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "The mail came from Inkpath's own server inside the mail.inkpath.net SPF range, and the link ends on app.inkpath.net, which asks only for the access code." },
  ],
  scope: { recipients: [], accounts: [], hosts: [], optional: { recipients: ["t.mokoena@trekvault.co.za"] } },
  skills: ["E-signature requests that are genuine", "Reply-To that is by design", "Access codes given out of band", "Correlating a request with the user's own thread history", "DKIM alignment with a sending subdomain"],
  reference:
    "E-signature requests are among the most imitated business lures, so genuine ones are reported often; the analyst skill is to verify by infrastructure and by the business context (an expected contract, an established counterpart, an out-of-band code), " +
    "as in NIST SP 800-61r3 guidance on validating reports before escalation. Brands and companies are fictional.",
};
