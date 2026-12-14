import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "ceo-quick-task",
  verdict: "malicious",
  summary:
    "Business email compromise of the gift-card kind, with our CEO's own address in From. Nothing on the screen gives it away, and the wording proves nothing either way: the same words arrive genuinely from real chief executives every December. The From line reads gareth.pennock@quillbarrow.co.uk, the tone and signature are his, and the request is one he really makes: the expense records show he asked the Office Manager for Cartwell gift cards for client thank-you cards in December 2024 and December 2025 and had the codes mailed to him, which the gift policy allows. " +
    "Our gateway's stamp decides it. SPF fails (203.0.113.75, a rented server in Romania, is not in quillbarrow.co.uk's SPF record, which allows only Exchange Online), there is no DKIM signature, and DMARC fails for header.from=quillbarrow.co.uk. Mail the CEO really writes leaves our own tenant, signed and aligned. " +
    "It was delivered anyway for two reasons the records explain: quillbarrow.co.uk publishes DMARC p=none (monitoring only, so receivers take no action, action=none), and an old mail flow rule from 2021 sets SCL -1 for any sender claiming our domain, so the spam filter skipped it (SFV:SKN). " +
    "Replies go elsewhere: the Reply-To header (it shows only in the raw source) is gareth.pennock@quillbarrow-ceo.com, registered three days ago, and n.oduya has already answered there. Her reply (open it from the Sent row in mail search) says she will buy the eight £50 cards when the shop opens at 9 and email the codes after; no later mail from her to that address exists yet, so no codes have left. Attackers copy requests that are normal in the company; codes sent by reply are cash the attacker spends at once. " +
    "Call the CEO on the directory number, call n.oduya now, before 9, so she does not buy the cards or send codes, purge the four copies, and tell b.farrant not to buy anything. Then raise the DMARC policy and the SCL -1 rule with the mail administrators (the mail-filtering action), so the next forged From of our own domain is filtered.",
  indicators: [
    {
      spots: ["h7", "h2"], type: "dmarc_fail", accept: ["spf_fail", "external_origin"], weight: "required", decides: true,
      explain: "Our gateway's Authentication-Results line is the one check that settles it: spf=fail for quillbarrow.co.uk from 203.0.113.75, dkim=none and dmarc=fail header.from=quillbarrow.co.uk. Anyone can type our CEO's address into From; only our own mail system can make it pass. A message he really sent leaves Exchange Online inside our tenant and passes.",
      proof: "Headers (our gateway's stamp): spf=fail (sender IP is 203.0.113.75) smtp.mailfrom=quillbarrow.co.uk; dkim=none; dmarc=fail action=none header.from=quillbarrow.co.uk; compauth=fail reason=000. DNS: quillbarrow.co.uk SPF 'include:spf.protection.outlook.com -all'.",
    },
    {
      spots: ["h5", "h6", "h8"], type: "external_origin", accept: ["sending_software"], weight: "required", decides: true,
      explain: "The message claims to be from inside the company, but our gateway logged it as coming from the internet as an anonymous sender, handed over by mail.quillbarrow-ceo.com (203.0.113.75), where a Postfix script created it. The CEO's real mail (e4, yesterday) was written in our own Exchange Online.",
      proof: "Headers: lowest Received 'by mail.quillbarrow-ceo.com (Postfix, from userid 1001)'; 'Received: from mail.quillbarrow-ceo.com (203.0.113.75)' into our MX; X-MS-Exchange-Organization-AuthAs: Anonymous; CrossTenant-FromEntityHeader: Internet.",
    },
    {
      spots: ["h1", "e5"], type: "reply_to_mismatch", accept: ["lookalike_domain"], weight: "bonus",
      explain: "The raw source holds a Reply-To header, gareth.pennock@quillbarrow-ceo.com, which is not the From address. It steers every answer to a domain the sender controls. On its own it is a reason to look; a real assistant or ticketing tool can set a Reply-To too. Here the directory lists no other mail address for the CEO, and the domain is three days old.",
      proof: "Raw headers: Reply-To: Gareth Pennock <gareth.pennock@quillbarrow-ceo.com>. Directory: Other mail addresses: none.",
    },
    {
      spots: ["h1", "h3", "h6", "h8", "w2"], type: "new_domain", weight: "bonus",
      explain: "The reply domain and the server that wrote the Message-ID belong to quillbarrow-ceo.com, registered on 5 December with the owner hidden. A real executive office does not live on a fresh domain that only wears the company name.",
      proof: "WHOIS quillbarrow-ceo.com: registered 2026-12-05, Hostinger, privacy-masked, parking name servers; first seen 2026-12-06.",
    },
    {
      spots: ["e3"], type: "user_replied", accept: ["unexpected_thread", "reply_to_mismatch"], weight: "bonus",
      explain: "Someone already answered: n.oduya's reply left at 08:11 for gareth.pennock@quillbarrow-ceo.com. It says she will buy the cards when the shop opens at 9 and email the codes after, and mail search shows nothing later from her to that address: no codes have left yet. The attacker now has a willing contact, so call her before 9.",
      proof: "Mail search: 08:11:26, RE: Client thank-you cards, n.oduya@quillbarrow.co.uk to gareth.pennock@quillbarrow-ceo.com, Sent (outbound); opened: 'I'll pick up the eight £50 cards then and email you the codes as soon as I'm back at my desk'.",
    },
    {
      spots: ["e9", "h9"], type: "unusual_request", accept: ["external_origin"], weight: "bonus",
      explain: "Why our filter let it through: the 2021 mail flow rule sets SCL -1 for any sender that claims quillbarrow.co.uk, so a forged From of our own domain skips spam filtering (SFV:SKN). With DMARC at p=none nothing else stopped it. This is a gap to close, not a sign the message is ours.",
      proof: "Records: Exchange admin centre, rule 'Phone system alerts', SCL -1 for sender domain quillbarrow.co.uk. Headers: SCL:-1, SFV:SKN.",
    },
  ],
  decoys: [
    { spot: "s1", explain: "The From address is the CEO's real one, which is exactly why it fools people. The From line is typed by the sender; the stamp shows our mail system did not send it." },
    { spot: "s14", explain: "Name and title are correct; they are on the public website. A correct signature is not evidence either way." },
    { spot: "e4", explain: "A genuine mail from the CEO yesterday, written in our own tenant. It shows what his real mail looks like; it is not a tell." },
    { spot: "s9", explain: "Being on a train before a client meeting is an ordinary reason to write instead of call. It proves nothing either way; the call to his known number is the check." },
    { spot: "s7", explain: "'Are you in the office?' is the classic opener of the gift-card scam, and real executives open quick requests the same way. The opener cannot decide it; the stamp does." },
    { spot: "s10", explain: "Gift cards are what this scam asks for, because codes are cash that cannot be recalled. Here the request itself is normal: the policy allows small gift cards on expenses, and the expense records show the CEO asked for Cartwell cards with the codes mailed to him in each of the last two Decembers. The content cannot decide this case; the stamp does." },
    { spot: "s11", explain: "Codes sent by reply are what an attacker wants, and also what the CEO really asked for last year (EXP-2025-1187: 'codes emailed to him'). What matters is where a reply goes: the raw source holds a Reply-To on quillbarrow-ceo.com." },
    { spot: "s12", explain: "A promise to approve the claim is pressure, and the CEO is the budget holder who approved the last two claims. It reads the same whoever sent it." },
    { spot: "s19", explain: "A thank-you for named client teams sounds personal, but client names are easy to copy from the website or a case study. The detail does not show who sent it." },
    { spot: "s15", explain: "'Sent from my mobile' is common in both real and fake requests. It is an excuse not to call only if you let it be one; it cannot decide the case." },
    { spot: "s8", explain: "A deadline before a meeting is how busy people write. It is pressure, but real requests carry it too, so it cannot decide the case." },
    { spot: "e10", explain: "Last December the CEO really did ask the Office Manager by email for thank-you gift cards. It shows the request is normal for him, which is why it fooled people; it says nothing about who sent this one. The stamp does." },
    { spot: "e11", explain: "The expense claims show genuine gift-card purchases the CEO requested and approved, with the codes mailed to him. A normal request is no proof the message is his; only our own mail system can send his address with a passing stamp." },
    { spot: "e8", explain: "The policy allows small gift cards on expenses, so the request breaks no rule. The check is who sent it, not what it asks." },
    { spot: "h4", explain: "Return-Path quillbarrow.co.uk matches From, so SPF was checked against our own domain, and failed. The match itself proves nothing; the SPF result does." },
  ],
  clears: [
    { spots: ["e4"], reason: "known_thread",
      explain: "Yesterday's mail from the CEO to sales@ is genuine: written in our own Exchange Online, Message-ID from our tenant. It is the yardstick the reported message fails." },
  ],
  auth: {
    sendingIp: "203.0.113.75",
    envelopeDomain: "quillbarrow.co.uk",
    fromDomain: "quillbarrow.co.uk",
    dkimDomain: "none",
    spfAuthorizes: false,
    dkimValid: false,
    spfAligned: false,
    dkimAligned: false,
    dmarcPolicy: "none",
    dmarcResult: "fail",
    explain:
      "Sending IP: 'Received: from mail.quillbarrow-ceo.com (203.0.113.75)' is the hop into Microsoft (CIP 203.0.113.75); the Postfix line below it is the sender's own server. " +
      "SPF: Return-Path gareth.pennock@quillbarrow.co.uk; TXT quillbarrow.co.uk is 'v=spf1 include:spf.protection.outlook.com -all', which lists only Exchange Online, so 203.0.113.75 is not authorised: fail. A failing SPF cannot count for DMARC, even though the domain matches From. " +
      "DKIM: there is no DKIM-Signature header: none. " +
      "DMARC (RFC 9989): _dmarc.quillbarrow.co.uk is 'p=none'; neither SPF nor DKIM passes aligned, so the result is fail, and p=none asks receivers to take no action (action=none). " +
      "Our own domain failed its own checks: the message did not come from our mail system.",
  },
  authDecisive: true,
  actions: {
    required: ["verify_out_of_band", "contact_actor_user", "purge_mailboxes", "notify_user", { action: "fix_mail_filter_gap", optional: true }, { action: "block_sender", optional: true }, { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "isolate_host", "block_hash", "report_mule_account", "genuine_go_ahead"],
  },
  skills: ["Reading our gateway's SPF, DKIM and DMARC results", "A forged From of our own domain", "Reply-To versus From", "Gift card requests", "What DMARC p=none lets through", "Why a normal-looking request is not proof"],
  reference:
    "Executive gift-card BEC; FBI IC3 2025 Internet Crime Report (published April 2026) ranks BEC second by reported loss, about USD 3.04 billion.",
};
