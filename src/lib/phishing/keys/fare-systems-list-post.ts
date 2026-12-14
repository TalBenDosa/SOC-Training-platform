import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "fare-systems-list-post",
  verdict: "legitimate",
  summary:
    "A genuine post by a fare-systems lead at a UK tram operator to the fare-ops list of Lumetram, the operators' association we are a member of. The list software (Mailman 3 on lists.lumetram.org) re-sent it to the list's members: " +
    "it put the [fare-ops] tag in front of the subject and appended its footer to the body. That broke the author's own DKIM signature (Verify signatures: key found at hm2025._domainkey.halvemere-tramways.co.uk, body hash does not match bh=), " +
    "and since the list sends from its own server with its own bounce address, SPF passes only for lists.lumetram.org. Nothing aligns with halvemere-tramways.co.uk, whose DMARC policy is p=reject, so our stamp reads dmarc=fail. " +
    "Before it changed anything, the list sealed what it saw: ARC instance i=1 by d=lumetram.org (cv=none, seal and message signature verify) records dkim=pass for the author's signature (header.b= is the start of the author's b= in the raw headers), " +
    "spf=pass from 192.0.2.246, the address the author's own SPF record lists and the hop the Received chain shows, and dmarc=pass. lumetram.org is a trusted ARC sealer in our tenant (ARC settings, change CHG0012947), " +
    "so Exchange Online accepted that earlier result: the ARC-Authentication-Results i=2 that Microsoft added says arc=pass with oda=1, and the stamp says compauth=pass reason=130 (the ARC result from a trusted ARC sealer overrode the DMARC failure). " +
    "The reporter subscribed on 26 November (welcome message in mail search) and received this author's earlier list post the same way. The request for validator counts is ordinary peer exchange on an operators' list. " +
    "Tell her it is genuine and that she may answer, and release it back to her inbox.",
  indicators: [],
  decoys: [
    { spot: "h9", explain: "Our stamp does say dmarc=fail for halvemere-tramways.co.uk, but read the rest of it: compauth=pass reason=130. The list footer and subject tag broke the author's body hash; Exchange Online trusted the ARC result of lists.lumetram.org, a sealer this tenant approved, which shows DKIM, SPF and DMARC passing when the list received the post." },
    { spot: "s1", explain: "The From domain halvemere-tramways.co.uk publishes p=reject and our stamp says dmarc=fail. That is what a mailing list does to every post from a p=reject domain: it sends from its own server (SPF passes for lists.lumetram.org, not for the author), and its changes break the author's DKIM. DMARC failing here says the message passed through a list, not that someone forged the author. The ARC chain carries the result from before the list." },
    { spot: "h3", explain: "The author's DKIM signature fails, and the signature check says why: the key exists at hm2025._domainkey.halvemere-tramways.co.uk, but the body hash no longer matches because the list appended its footer (and the subject it signed now carries the [fare-ops] tag). The list's own ARC-Authentication-Results recorded dkim=pass for this very signature (header.b= matches its b=) before the change." },
    { spot: "s2", explain: "[fare-ops] is the list's subject prefix (Mailman subject_prefix). Every post to the list carries it, including the earlier post in mail search." },
    { spot: "s14", explain: "The footer link is the list's own information page on lists.lumetram.org, the host whose server, SPF record and ARC key are all lumetram.org. The URLs tool shows the Postorius list page with a subscription form that asks only for an email address." },
    { spot: "h5", explain: "The Return-Path is the list's bounce address. A list always replaces the envelope sender so bounces reach the list, which is why SPF is checked against lists.lumetram.org and passes there." },
    { spot: "s7", explain: "Asking members for validator counts and rollout dates is the ordinary purpose of an operators' fare-systems list: no credentials, no payment, no link, no attachment, and the answer goes to the list or to a sender whose path we verified." },
    { spot: "s4", explain: "Our transport rule puts this banner on every message from outside. A list post is outside mail by definition." },
  ],
  auth: {
    sendingIp: "192.0.2.245",
    envelopeDomain: "lists.lumetram.org",
    fromDomain: "halvemere-tramways.co.uk",
    dkimDomain: "lumetram.org",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: false,
    dkimAligned: false,
    dmarcPolicy: "reject",
    dmarcResult: "fail",
    explain:
      "Sending IP: 'Received: from mail.lists.lumetram.org (192.0.2.245)' is the hop into Microsoft (our stamp sits right above it; CIP:192.0.2.245 in X-Forefront-Antispam-Report). The hops below it are the list's own Postfix (localhost) and, further down, the author's server mx2.halvemere-tramways.co.uk (192.0.2.246). " +
      "Envelope: Return-Path fare-ops-bounces@lists.lumetram.org, so SPF is checked against lists.lumetram.org: 'v=spf1 ip4:192.0.2.245 -all' authorises the sending IP. lists.lumetram.org is not the same organisational domain as halvemere-tramways.co.uk, so SPF does not count for DMARC. " +
      "DKIM: there are two signatures. The first (topmost, added by the list's server) is d=lumetram.org s=lm2026: the key is published and the signature verifies, but lumetram.org does not align with the From domain. The second is the author's d=halvemere-tramways.co.uk s=hm2025: the key is published, but the body hash fails after the list appended its footer, so it cannot count either. The ARC-Message-Signature (also d=lumetram.org) is not a DKIM signature and never counts for DMARC. " +
      "DMARC (RFC 9989): _dmarc.halvemere-tramways.co.uk p=reject; no aligned pass, so DMARC fails, as our stamp says. " +
      "What saves it is ARC, not DMARC: the list's ARC set i=1 verifies and records spf, dkim and dmarc pass for the author's domain; lumetram.org is in our ArcTrustedSealers, so Exchange Online wrote compauth=pass reason=130 (and oda=1 in its own ARC-Authentication-Results i=2) and delivered to the inbox.",
  },
  actions: {
    required: ["notify_user", "release_message"],
    wrong: ["purge_mailboxes", "block_sender", "report_brand", "block_url", "mark_spam", "reset_credentials"],
  },
  clears: [
    { spots: ["h1", "h2", "h6", "h4"], reason: "aligned_auth", accept: ["real_infrastructure", "explained_auth_failure"],
      explain: "The list sealed the message before changing it: ARC i=1 by d=lumetram.org verifies (cv=none, first hop), and its ARC-Authentication-Results records dkim=pass for the author's signature (header.b= is the first characters of that signature's b=), spf=pass from 192.0.2.246 (the address in the author's SPF record and in the Received hop from mx2.halvemere-tramways.co.uk) and dmarc=pass for halvemere-tramways.co.uk. The list's own DKIM signature verifies too, so the seal and the delivery come from the same list server." },
    { spots: ["e8", "e9"], reason: "approved_change", accept: ["real_infrastructure", "explained_auth_failure"],
      explain: "Our tenant trusts lumetram.org as an ARC sealer (ArcTrustedSealers), set under the approved change CHG0012947 after list posts from p=reject members landed in Junk (the March 2025 Junk row in mail search). The value is the d= of the ARC-Seal in this message, which is why the stamp reads compauth=pass reason=130 and Microsoft's own ARC-Authentication-Results says arc=pass with oda=1." },
    { spots: ["e6", "e4", "e10"], reason: "consented_sender", accept: ["known_thread"],
      explain: "The reporter subscribed to fare-ops on 26 November (the list's welcome message), a week after the Lumetram members' meeting she mentions, which she attended (membership register, 18-19 November). We have been a member of Lumetram since 2019. The same author's earlier post on 1 December reached her and m.hrubes through the same list path with the same results; today's three recipients are the three staff on the list." },
  ],
  scope: {
    recipients: [], accounts: [], hosts: [],
    optional: { recipients: ["t.vesela@dpkorvany.cz", "m.hrubes@dpkorvany.cz", "l.kratochvil@dpkorvany.cz"] },
  },
  keyTerms: ["ARC"],
  skills: [
    "Mailing lists and DMARC (indirect mail flow)",
    "Reading an ARC chain (ARC-Seal, ARC-Message-Signature, ARC-Authentication-Results)",
    "Trusted ARC sealers and compauth reason 130",
    "DKIM body hash failure after a list footer",
    "Several DKIM signatures: which one counts",
    "Closing a reported legitimate mail",
  ],
  reference:
    "Indirect mail flow through mailing lists: RFC 7960 (DMARC interoperability, section 3.2.3, mailing lists) and RFC 8617 (Authenticated Received Chain). Microsoft Learn, 'Configure trusted ARC sealers' and 'Anti-spam message headers' (compauth reason 130: the ARC result from a trusted ARC sealer overrode the DMARC failure; arc=pass with oda=1 in the last ARC-Authentication-Results). " +
    "Mailman 3 can ARC-sign list posts instead of rewriting From. A list post from a p=reject domain that fails DMARC is one of the most common false positives in a reported-phish queue.",
};
