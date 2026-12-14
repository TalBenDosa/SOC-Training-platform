import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "membership-renewal-hold",
  verdict: "malicious",
  summary:
    "Exact-domain spoofing of Cartwell, with the landing page hidden behind an email service provider's click tracker. The message looks exactly like Cartwell's mail (dark top bar, orange rect button, Leeds footer), the From address really is membership@cartwell.co.uk, " +
    "and every link, the footer included, hovers to e.postwyn.net: a click-tracking host that many genuine senders use, so the hover proves nothing either way. " +
    "Two tool facts decide it. Our gateway's stamp: SPF passes only for trivanto-mail.com, which is not aligned with cartwell.co.uk, there is no DKIM signature, so DMARC fails and Cartwell's p=quarantine held it. " +
    "And the comparison with Cartwell's own receipt of 9 November in Mail search: that one came from mx-out6.cartwell.co.uk, signed d=cartwell.co.uk, with our stamp showing dmarc=pass; the held copy came from a bulk server in Moldova with that server's own Message-ID. " +
    "The URLs tool then shows where the tracker leads: the button and the text link go to plusrenew-uk.com (two days old), which asks for the Cartwell password and the card, while the footer links go to the real cartwell.co.uk. " +
    "Do not release it; keep all 31 copies in quarantine (none reached a mailbox), block the sender and the payment site, deny the release request of both requesters (j.pengelly and r.mcbride), and tell them why.",
  indicators: [
    {
      spots: ["h1", "s1", "h4", "h8"], type: "dmarc_fail", accept: ["dkim_fail"], weight: "required", decides: true,
      explain: "DMARC asks: did SPF or DKIM pass for a domain aligned with From? Here neither did, so cartwell.co.uk never sent this. Cartwell's p=quarantine told our gateway to hold it, and the release request asks us to overrule the brand.",
      proof: "Headers: our stamp (Authentication-Results) spf=pass smtp.mailfrom=trivanto-mail.com, dkim=none, dmarc=fail action=quarantine, compauth=fail; DNS query: _dmarc.cartwell.co.uk p=quarantine.",
    },
    {
      spots: ["h3", "h5"], type: "sending_software", accept: ["brand_inconsistency"], weight: "required", decides: true,
      explain:
        "Open the genuine November receipt and put the two side by side. Cartwell's own mail leaves from mx-out6.cartwell.co.uk inside Cartwell's SPF range, carries a Cartwell Message-ID and a d=cartwell.co.uk signature. " +
        "The held copy came from mta2.trivanto-mail.com in Moldova, with that server's Message-ID and no signature. Same From line, different sender.",
      proof: "Headers (Received from mta2.trivanto-mail.com (203.0.113.94), Message-ID @mta2.trivanto-mail.com) against Mail search: the 9 November receipt (m1) from mx-out6.cartwell.co.uk (192.0.2.166), DKIM d=cartwell.co.uk s=cw2026, stamp dmarc=pass.",
    },
    {
      spots: ["h2"], type: "return_path_mismatch", weight: "required",
      explain: "The envelope sender is bounce-71k3@trivanto-mail.com, a domain with no relation to Cartwell. The From line is only text the sender typed; the envelope shows who really sent it.",
      proof: "Headers: Return-Path; Domain lookup: trivanto-mail.com registered 2026-11-19.",
    },
    {
      spots: ["s10", "s11", "w5"], type: "new_domain", weight: "required",
      explain: "The tracker is only the first hop. Followed to the end, the button and the text link land on plusrenew-uk.com, registered two days before the mail, which asks for the Cartwell password and then the card.",
      proof: "URLs tool: e.postwyn.net 302 to plusrenew-uk.com/cartwell/membership/payment, then the sign-in page; Domain lookup: plusrenew-uk.com created 2026-12-06, certificate and CT 2026-12-06.",
    },
    {
      spots: ["s10", "s11"], type: "url_shortener", weight: "bonus",
      explain: "Every link is wrapped in an email service provider's click tracker, so hovering shows only e.postwyn.net. Genuine marketing mail does the same, which is why the wrapper is not a verdict: follow it.",
      proof: "URLs tool: each e.postwyn.net link answers 302 with its real destination.",
    },
    {
      spots: ["h3", "h2", "h5"], type: "bad_reputation", weight: "bonus",
      explain: "Two intel engines rate the sending address suspicious, and their notes are facts you can weigh: it has sent mail with 40 different From domains since 30 November, organisations that have nothing to do with each other, which no single sender is entitled to do, and it is not in Cartwell's SPF range (192.0.2.160/28).",
      proof: "IP lookup: Arclight suspicious (mail with 40 different From domains since 2026-11-30), Northwatch suspicious (mail to spam-trap addresses on 2026-12-08); DNS query: _spf.cartwell.co.uk lists 192.0.2.160/28 only.",
    },
    {
      spots: ["s8", "s5"], type: "unusual_request", weight: "bonus",
      explain: "The membership was already renewed: the genuine receipt of 9 November says Cartwell charged GBP 89.00 for the membership year from 9 November 2026. A renewal that 'did not go through' a month later does not fit the account's own history.",
      proof: "Mail search: open the 9 November receipt from membership@cartwell.co.uk.",
    },
    {
      spots: ["s8", "s10"], type: "payment_request", accept: ["credential_request"], weight: "bonus",
      explain: "The goal is the card and the account password.",
      proof: "URLs tool: login form, then card number, expiry, CVV and billing postcode.",
    },
    {
      spots: ["s9"], type: "urgency", weight: "bonus",
      explain: "A short deadline (10 December) to keep benefits.",
    },
    {
      spots: ["s6"], type: "generic_greeting", weight: "bonus",
      explain: "Cartwell's real mails use the account name (the November receipt says 'Hello Jenna'); the spoof does not know it.",
    },
    {
      spots: ["t1"], type: "mass_recipients", weight: "bonus",
      explain: "Message trace: 31 copies of the same message, all held by the gateway. A real renewal notice goes to one member, not to 31 staff at once.",
    },
  ],
  decoys: [
    { spot: "s13", explain: "'Your orders' goes through the same tracker, but it ends on the genuine Cartwell sign-in on www.cartwell.co.uk. Kits send the footer to the real site so that a quick test click looks right." },
    { spot: "s14", explain: "'Your account' also ends on www.cartwell.co.uk after the tracker. Only the button and the text link go elsewhere." },
    { spot: "s15", explain: "'Help' ends on Cartwell's real help page. A link that lands on the brand proves nothing about the others." },
    { spot: "s4", explain: "The wordmark is right. Exact-domain spoofs copy the real template perfectly; that is why the user asked for a release." },
    { spot: "s7", explain: "Tollmere really has a Cartwell Plus business membership. The sender did not need to know that: the same text went to 31 people, and many companies use the marketplace." },
    { spot: "s17", explain: "Cartwell's real footer address, copied." },
    { spot: "s16", explain: "The 'replies are not read' line is copied from real Cartwell mail. It proves nothing either way; it only discourages the user from replying and asking." },
  ],
  clears: [
    { spots: ["e3", "w1"], reason: "real_infrastructure", accept: ["aligned_auth", "brand_owned_domain"],
      explain: "The 9 November receipt is Cartwell's own mail: mx-out6.cartwell.co.uk (192.0.2.166, inside _spf.cartwell.co.uk), DKIM d=cartwell.co.uk s=cw2026 verifies, and our stamp on it says dmarc=pass. It is the yardstick the held copy fails." },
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
    required: ["block_url", "block_sender", "notify_user", "deny_release_all", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam"],
  },
  authDecisive: true,
  skills: ["Exact-domain spoofing and DMARC", "Following click-tracking redirects to the final host", "Comparing with the brand's real sending infrastructure", "Deciding on quarantine release requests"],
  reference:
    "Exact-domain spoofing of brands with DMARC at p=quarantine, and the risk of user-requested quarantine releases (Microsoft Defender for Office 365 guidance on spoof intelligence and quarantine release); " +
    "phishing links wrapped in the click-tracking domains of legitimate email marketing services so that hovering shows a trusted host (Trustwave SpiderLabs, 'Trusted Domain, Hidden Danger: Deceptive URL Redirections in Email Phishing Attacks', 2024; Microsoft Threat Intelligence, open-redirector credential phishing campaign, August 2021). Brand and provider are fictional.",
};
