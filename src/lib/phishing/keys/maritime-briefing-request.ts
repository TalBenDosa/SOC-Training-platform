import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "maritime-briefing-request",
  verdict: "malicious",
  summary:
    "An exact-domain spoof of a real outside contact, in the pattern of the North Korean (Kimsuky) campaigns against policy researchers. The From line is Dr. Maren Oudekerk's real address at the Velmont Institute, the tone, the signature and the reference to last month's Canberra dialogue all match her, and there is no link or attachment: the whole aim is a written answer. " +
    "Two tool facts decide it. Our Google stamp: SPF softfails because the sending server 203.0.113.17 is not in velmont-institute.org's SPF record, there is no DKIM signature, so DMARC fails. Velmont publishes p=none, which tells receivers to deliver a failing message anyway, which is exactly why the sender chose to forge this domain. " +
    "And the comparison with her genuine invitation of 13 November in Mail search: that one left mail.velmont-institute.org (198.51.100.162), was written in Thunderbird, carries a Velmont Message-ID and a d=velmont-institute.org signature that passes. The reported copy came straight from a VPS (vps-17.tarnhollow-host.net, leased on 2 December) through PHPMailer, with that server's Message-ID, at 00:41 in The Hague. " +
    "The hidden part is in the raw headers only: Reply-To maren.oudekerk.vi@orbimail.io, a free webmail box, so pressing Reply in Gmail sends the answer to the sender, not to Maren. " +
    "Tell the user not to answer and, if she wants to help, to write to Maren's known address as a new message; tell Maren and her institute that their domain is being used (and that p=none lets it through); search for anyone who already wrote to the orbimail address.",
  indicators: [
    {
      spots: ["h1", "s1", "h5"], type: "dmarc_fail", accept: ["spf_fail", "dkim_fail"], weight: "required", decides: true,
      explain:
        "DMARC asks whether SPF or DKIM passed for a domain aligned with From. Here SPF softfails (203.0.113.17 is not 198.51.100.162, the only server velmont-institute.org authorises) and there is no DKIM signature at all, so nothing aligned passed and DMARC fails. " +
        "Gmail still delivered it because Velmont's record says p=none: monitor only, take no action. A p=none domain can be forged by anyone and the message still lands in the inbox, which is the weakness the joint FBI, State Department and NSA advisory of May 2024 describes.",
      proof: "Headers: our stamp (Authentication-Results: mx.google.com) spf=softfail ... smtp.mailfrom=m.oudekerk@velmont-institute.org; dmarc=fail (p=NONE sp=NONE dis=NONE); no DKIM-Signature in the source. DNS query: velmont-institute.org SPF 'v=spf1 ip4:198.51.100.162 ~all', _dmarc 'p=none'.",
    },
    {
      // Wave P (Tal 2026-12-14): a supporting finding; the authentication results and the comparison decide.
      spots: ["h2"], type: "reply_to_mismatch", accept: ["freemail_sender"], weight: "bonus",
      explain:
        "The message view shows only the From line, but the raw headers carry Reply-To maren.oudekerk.vi@orbimail.io. Pressing Reply sends the answer to that free webmail box, not to Maren. A forger can put any address in From and never see replies, so the Reply-To is where the answers are meant to go. Her genuine mail has no Reply-To.",
      proof: "Headers: Reply-To: Maren Oudekerk <maren.oudekerk.vi@orbimail.io>; Domain lookup: orbimail.io is a free webmail service (Orbimail GmbH). Mail search: the 13 November message from her has no Reply-To header.",
    },
    {
      spots: ["h3", "h4", "h7"], type: "sending_software", weight: "required",
      explain:
        "Put the reported copy next to her genuine invitation of 13 November. The genuine one went from her Thunderbird to Velmont's own server mail.velmont-institute.org (198.51.100.162, inside its SPF record) and was signed d=velmont-institute.org. " +
        "The reported one entered Google directly from vps-17.tarnhollow-host.net (203.0.113.17), a VPS address leased on 2 December, was written by PHPMailer, a script library, and carries the VPS's own host name in its Message-ID. Same From line, different sender.",
      proof:
        "Headers: Received from vps-17.tarnhollow-host.net [203.0.113.17] by mx.google.com, X-Mailer: PHPMailer 6.9.3, Message-ID @vps-17.tarnhollow-host.net. IP lookup: 203.0.113.17 AS64740 Tarnhollow Hosting, VPS range leased 2026-12-02. " +
        "Mail search: open the 13 November message (Received from mail.velmont-institute.org [198.51.100.162], User-Agent Mozilla Thunderbird, DKIM d=velmont-institute.org s=vel2025, our stamp dkim=pass and dmarc=pass).",
    },
    {
      spots: ["h6"], type: "odd_timing", weight: "bonus",
      explain:
        "The Date header says 23:41 UTC, which is 00:41 in The Hague, and it is written in UTC (+0000). Maren's genuine mails are sent in office hours and carry her own time zone (+0100). Not proof by itself, but it does not fit the person.",
      proof: "Headers: Date: Mon, 7 Dec 2026 23:41:07 +0000; Mail search: the 13 November message, Date 10:18:42 +0100.",
    },
    {
      spots: ["s6", "s10", "s7", "s8", "s9"], type: "unusual_request", weight: "bonus", accept: ["impersonates_contact", "info_elicitation"],
      explain:
        "The request is the whole attack: a written assessment of a sensitive policy question 'for a closed-door briefing', with a deadline but no meeting, no call and no document from her. The advisory describes exactly this: messages in the name of real academics and journalists that ask for opinions and analysis, sent to be answered by email.",
    },
  ],
  decoys: [
    { spot: "s5", explain: "The Canberra dialogue really happened and Tamsin really spoke there. The speakers' list was on the public programme page, so a stranger could quote it. A true detail is not proof of who wrote the mail." },
    { spot: "s12", explain: "The signature is word for word the one in her genuine mails. Signatures are easy to copy from any earlier message or from the institute's website." },
    { spot: "s13", explain: "The Velmont Institute is a real partner of the institute and the line is correct. The question is not who Velmont is but who sent this message." },
    { spot: "s4", explain: "A personal greeting with the right first name. A forger who knows the dialogue programme knows her name too." },
  ],
  clears: [
    {
      spots: ["e2", "w1"], reason: "real_infrastructure", accept: ["aligned_auth", "known_thread", "brand_owned_domain"],
      explain:
        "Maren's genuine invitation of 13 November is the yardstick: it came from mail.velmont-institute.org (198.51.100.162, the only address in Velmont's SPF record), from Thunderbird, signed d=velmont-institute.org with the vel2025 key that velmont-institute.org publishes, and our Google stamp on it says dkim=pass, spf=pass and dmarc=pass. The reported copy fails every one of those comparisons.",
    },
  ],
  actions: {
    required: [
      "notify_user",
      { action: "warn_impersonated", alt: ["verify_out_of_band"] },
      "check_clicks",
      { action: "purge_mailboxes", optional: true },
      { action: "block_sender", optional: true },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "reset_credentials", "isolate_host", "genuine_go_ahead"],
  },
  auth: {
    sendingIp: "203.0.113.17",
    envelopeDomain: "velmont-institute.org",
    fromDomain: "velmont-institute.org",
    dkimDomain: "none",
    spfAuthorizes: false,
    dkimValid: false,
    spfAligned: false,
    dkimAligned: false,
    dmarcPolicy: "none",
    dmarcResult: "fail",
    explain:
      "Sending IP: the hop into Google is 'Received: from vps-17.tarnhollow-host.net (vps-17.tarnhollow-host.net. [203.0.113.17]) by mx.google.com'; there is no hop below it, the script spoke to Gmail directly. " +
      "Envelope: Return-Path m.oudekerk@velmont-institute.org, so SPF is checked for velmont-institute.org. From: velmont-institute.org. " +
      "SPF: TXT velmont-institute.org 'v=spf1 ip4:198.51.100.162 ~all' does not list 203.0.113.17, and '~all' makes the result softfail (Gmail writes 'domain of transitioning ... does not designate'): not authorised, so not aligned either. " +
      "DKIM: the source has no DKIM-Signature header, so there is nothing to verify (her genuine mail is signed d=velmont-institute.org s=vel2025). " +
      "DMARC (RFC 9989): _dmarc.velmont-institute.org 'p=none'; no aligned pass, so DMARC fails, and p=none asks the receiver to take no action, which is why the message reached the inbox.",
  },
  authDecisive: true,
  skills: [
    "Exact-domain spoofing of a known contact under a p=none DMARC policy",
    "Finding a Reply-To that the message view hides",
    "Comparing a message with the contact's genuine mail (server, client, signature)",
    "Spear-phishing that asks for an answer, not a click",
    "Telling the impersonated contact about their DMARC policy",
  ],
  reference:
    "FBI, U.S. Department of State and NSA joint cybersecurity advisory 'North Korean Actors Exploit Weak DMARC Security Policies to Mask Spearphishing Efforts' (2 May 2024, https://www.ic3.gov/CSA/2024/240502.pdf): Kimsuky actors pose as journalists, academics and East Asia experts, spoof domains whose DMARC policy is p=none or missing, " +
    "ask for opinions and analysis, and route replies to attacker-controlled addresses; the advisory recommends p=quarantine or p=reject. NSA press release of the same day. Organisations and people are fictional.",
};
