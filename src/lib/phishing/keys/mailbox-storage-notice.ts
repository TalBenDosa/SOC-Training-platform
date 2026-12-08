import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "mailbox-storage-notice",
  verdict: "malicious",
  summary:
    "Credential phishing dressed as an IT quota warning. The sender domain nexacorp-helpdesk.com was registered three days ago and only borrows the company name; " +
    "our own transport rule marked the mail external and Outlook showed a first-contact tip. The link text shows an internal portal address, but the real target is " +
    "a plain-HTTP page on mailquota-upgrade.top, with 'nexacorp-helpdesk.com' placed as a subdomain to look familiar, that asks for the user's password with the address pre-filled. " +
    "SPF passes only because the attacker published SPF for their own domain; there is no DKIM signature and no DMARC record. NexaCorp has no self-service quota page: quota is raised by ticket.",
  indicators: [
    {
      spots: ["s1"], type: "lookalike_domain", weight: "required",
      explain: "The address is not @nexacorp.com. nexacorp-helpdesk.com is a separate domain anyone could register; adding a word like 'helpdesk' to a brand is the most common look-alike pattern.",
      proof: "WHOIS: registered 2026-12-05 through a retail registrar, privacy-masked.",
    },
    {
      spots: ["s4", "h2"], type: "external_origin", weight: "required",
      explain: "Our IT department sends from inside the tenant. The [EXTERNAL] banner and X-MS-Exchange-Organization-AuthAs: Anonymous show the message came from the internet.",
      proof: "Headers: AuthAs Anonymous, CrossTenant-FromEntityHeader Internet, first hop mail.nexacorp-helpdesk.com (203.0.113.41).",
    },
    {
      spots: ["s9", "s2"], type: "urgency", weight: "required",
      explain: "A 24-hour deadline is there to make the reader act before thinking or checking with IT.",
    },
    {
      spots: ["s11", "s12"], type: "link_text_mismatch", weight: "required",
      explain: "The text shows https://portal.nexacorp.com/..., but hovering shows the real target on mailquota-upgrade.top. Only the target counts.",
      proof: "URL tool: the href resolves to 203.0.113.42, a sign-in page that is not ours.",
    },
    {
      spots: ["s11", "s12"], type: "no_https", weight: "required",
      explain: "The real target is http://, so the password would travel in clear text. No real NexaCorp sign-in page is served without TLS.",
      proof: "URL tool: final page plain HTTP, browser shows 'Not secure'.",
    },
    {
      spots: ["s11", "s12"], type: "subdomain_trick", weight: "bonus",
      explain: "nexacorp-helpdesk.com.mailquota-upgrade.top: the registered domain is the last part, mailquota-upgrade.top. Everything before it is a subdomain the attacker chose.",
    },
    {
      spots: ["s7"], type: "generic_greeting", weight: "bonus",
      explain: "Our IT knows your name; 'Dear User' is typical of a bulk mail sent to many addresses.",
    },
    {
      spots: ["s10"], type: "threat_consequence", weight: "bonus",
      explain: "Threatening suspension adds fear to the deadline.",
    },
    {
      spots: ["s10"], type: "language_errors", weight: "bonus",
      explain: "'loose access' and 'Kindly upgrade' are not how our IT writes.",
    },
    {
      spots: ["s1"], type: "new_domain", weight: "bonus",
      explain: "A domain three days old sending to 46 of our mailboxes is a campaign, not a service.",
      proof: "WHOIS 2026-12-05; link domain mailquota-upgrade.top registered 2026-12-06.",
    },
    {
      spots: ["h3"], type: "brand_inconsistency", weight: "bonus",
      explain: "Our IT notices come from Exchange, not from a PHP mailing script on a rented server.",
      proof: "X-Mailer: PHPMailer 6.9.1.",
    },
  ],
  decoys: [
    { spot: "s15", explain: "The Service Desk extension and address are real. Attackers copy them from the intranet or older mail, so they prove nothing either way." },
    { spot: "h4", explain: "203.0.113.41 is the address in the attacker's own SPF record, so SPF passes. It only says the server may send for nexacorp-helpdesk.com, a domain the attacker owns." },
    { spot: "h1", explain: "Return-Path matches the From domain, so SPF is checked against nexacorp-helpdesk.com and is aligned. Alignment with the attacker's own domain proves nothing about NexaCorp." },
    { spot: "s3", explain: "06:47 on a Tuesday is an ordinary start of day in London; the time is not a tell here." },
  ],
  auth: {
    sendingIp: "203.0.113.41",
    envelopeDomain: "nexacorp-helpdesk.com",
    fromDomain: "nexacorp-helpdesk.com",
    dkimDomain: "none",
    spfAuthorizes: true,
    dkimValid: false,
    spfAligned: true,
    dkimAligned: false,
    dmarcPolicy: "no record",
    dmarcPass: false,
    explain:
      "Sending IP: the lowest Microsoft hop says 'Received: from mail.nexacorp-helpdesk.com (203.0.113.41)'; the Postfix hop below it is the attacker's own server talking to itself. " +
      "Envelope: Return-Path it-support@nexacorp-helpdesk.com. SPF: TXT nexacorp-helpdesk.com is 'v=spf1 ip4:203.0.113.41 -all', so 203.0.113.41 is authorised (pass), and the envelope domain equals the From domain (aligned). " +
      "DKIM: there is no DKIM-Signature header at all, so there is nothing to verify (none). " +
      "DMARC: _dmarc.nexacorp-helpdesk.com returns nothing, so there is no policy and no DMARC result; the receiver falls back to its own filtering. " +
      "Every check is about the attacker's own domain: none of it says anything about nexacorp.com.",
  },
  actions: {
    required: ["purge_mailboxes", "block_url", "block_sender", "check_clicks"],
    wrong: ["release_message", "mark_spam"],
  },
  reference:
    "Mailbox-quota credential harvest, one of the most reported IT-notice lures; pattern described in CISA, NSA, FBI and MS-ISAC 'Phishing Guidance: Stopping the Attack Cycle at Phase One' (Oct 2023).",
};
