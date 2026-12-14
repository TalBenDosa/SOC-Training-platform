import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "mailbox-storage-notice",
  verdict: "malicious",
  summary:
    "Credential phishing dressed as a Fenmarrow IT Service Desk storage notice. On the screen it is a believable notice: our blue IT look, a named greeting, the real extension 2250, a ticket number in our INC format and a sensible request. The outside origin and the CAUTION banner decide nothing here: our service desk is outsourced to Brackenmoor IT Services and its real mail comes from outside too, from fenmarrow-servicedesk.co.uk. " +
    "The tools decide. The supplier register names the desk's one sending domain and portal, fenmarrow-servicedesk.co.uk, registered to Brackenmoor in 2021, and the genuine desk mail of the day before came from it. This notice came from fenmarrow-itdesk.com, registered on 5 December through a retail registrar with the owner hidden, on rented hosting in the Netherlands, and its storage page is a sign-in form, pre-filled with the reader's address, that posts the password to that domain. The desk's own article on full mailboxes sends staff to Outlook or to the desk's portal on fenmarrow-servicedesk.co.uk, not to a sign-in page on another domain. " +
    "The rest agrees: a PHP mailing script sent it; the same notice reached 46 of our mailboxes within two minutes, the service desk's own shared mailbox among them. " +
    "Three people opened it and nobody posted the form. Purge the copies, block the domain at the gateway and the proxy, and tell the three who opened it.",
  indicators: [
    {
      spots: ["w1", "s1", "s11", "s12", "e1", "e2", "e3", "e12", "e13", "e5", "e6", "e7", "e8", "e9", "e10", "e14"], type: "new_domain", accept: ["lookalike_domain"], weight: "required", decides: true,
      explain: "Our service desk is outsourced and mails from outside, so the question is whether this is its domain. The supplier register says the desk sends only from fenmarrow-servicedesk.co.uk, which Brackenmoor IT Services registered in 2021. fenmarrow-itdesk.com is a different domain: registered on 5 December, privacy-masked, through a retail registrar, with a free certificate from the next day. A brand-plus-word name is normal for an outsourced desk; this one belongs to nobody we contract with.",
      proof: "Records: supplier register SUP-0217 (desk mail from servicedesk@fenmarrow-servicedesk.co.uk). Domain lookup / WHOIS fenmarrow-itdesk.com: registered 2026-12-05, NameSilo, REDACTED FOR PRIVACY; certificate Let's Encrypt from 2026-12-06. fenmarrow-servicedesk.co.uk: 2021-03-29, Brackenmoor IT Services Ltd.",
    },
    {
      spots: ["s11", "s12"], type: "credential_request", weight: "required",
      explain: "The 'storage page' is a sign-in form with the reader's address already filled in, posting to fenmarrow-itdesk.com. The desk's own article handles storage in Outlook or by a ticket in the desk portal on fenmarrow-servicedesk.co.uk; this form sits on another domain, registered three days before.",
      proof: "URLs tool: the storage link redirects to /mailbox/signin, a 'Sign in to Fenmarrow Water' form with the address pre-filled that posts to https://portal.fenmarrow-itdesk.com/mailbox/auth.php. Records: KB-1024 'Mailbox full'.",
    },
    {
      spots: ["s1", "s11", "s12", "e1", "e2", "e3", "e12", "e13", "e5", "e6", "e7", "e8", "e9", "e10"], type: "lookalike_domain", weight: "bonus",
      explain: "fenmarrow-itdesk.com puts our name in front of a word that fits the story, just as our real desk domain fenmarrow-servicedesk.co.uk does. That is why the name alone is only a reason to look it up.",
    },
    {
      spots: ["e1", "e2", "e3", "e13", "t1"], type: "mass_recipients", weight: "bonus",
      explain: "The mail search shows the same notice in 46 of our mailboxes within two minutes, including the service desk's own shared mailbox (servicedesk@). A real quota warning is about one mailbox, and the desk does not warn itself.",
      proof: "Message trace: 46 recipients, 46 delivered. Mail search: servicedesk@fenmarrow-water.co.uk at 06:49:37.",
    },
    {
      spots: ["s9"], type: "urgency", weight: "bonus",
      explain: "A date two days away, tied to the change freeze. Real IT notices set dates like this too, so it is pressure, not proof.",
    },
    {
      spots: ["h3"], type: "sending_software", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "Brackenmoor's desk mail comes from its ticketing system on its own network (198.51.100.224/28 in its SPF), not from a PHP mailing script on a rented server.",
      proof: "X-Mailer: PHPMailer 6.9.1.",
    },
    {
      spots: ["e5", "e6", "e7", "e8", "e9", "e10"], type: "user_clicked", weight: "bonus",
      explain: "Three people opened the page from the mail (GET rows from their own workstations). Opening gives nothing away and none of them posted the form, but they are the people to tell and to watch.",
    },
  ],
  decoys: [
    { spot: "s4", explain: "The CAUTION banner is on every mail from our outsourced service desk, because Brackenmoor sends from its own domain outside our tenant. It says the mail came from outside, which is normal here, not who sent it." },
    { spot: "h2", explain: "AuthAs Anonymous is Exchange's note that the sender did not sign in to our tenant: the mail came in from the internet. Our desk's real mail is anonymous too." },
    { spot: "e15", explain: "The desk's own article on full mailboxes: the yardstick for what a real storage notice asks, not a finding on its own." },
    { spot: "h6", explain: "Our gateway's stamp says spf=pass and dmarc=bestguesspass for fenmarrow-itdesk.com. Nothing here fails: the sender's own domain publishes SPF and no DMARC record, and the mail came from its server. A pass proves only which domain sent it; who owns that domain is the next question, and the domain lookup answers it." },
    { spot: "e4", explain: "A genuine service-desk mail the day before, from servicedesk@fenmarrow-servicedesk.co.uk, the domain the supplier register names. It shows what a real desk mail looks like, from outside too, not a tell against this one." },
    { spot: "s15", explain: "ext. 2250 and the opening hours are the real IT Service Desk details. They are on the intranet for anyone to copy; they prove nothing either way. Calling that number yourself is the right check." },
    { spot: "s20", explain: "INC0048213 follows our real ticket format (yesterday's genuine desk mail was INC0048126). The format is in every mail the desk sends, so anyone who has seen one can copy it. It neither proves nor disproves anything." },
    { spot: "s7", explain: "A greeting by first name looks personal, but names and addresses come together in any staff list or old mail. It proves nothing either way." },
    { spot: "s8", explain: "A plausible mailbox size is easy to invent; the notice cannot show it really read her mailbox." },
    { spot: "s10", explain: "Returned mail when a mailbox is full is how Exchange really behaves, so this line is true in general and says nothing about the sender." },
    { spot: "s16", explain: "Our company name and department, copied from a genuine notice. Public details prove nothing either way." },
    { spot: "s6", explain: "The logo is a copy of ours. A familiar logo is the easiest thing to copy; where the mail came from and where the link goes decide." },
    { spot: "h4", explain: "203.0.113.41 is the address in the attacker's own SPF record, so SPF passes. It only says the server may send for fenmarrow-itdesk.com, a domain the attacker owns." },
    { spot: "h1", explain: "Return-Path matches the From domain, so SPF is checked against fenmarrow-itdesk.com and is aligned. Alignment with the attacker's own domain proves nothing about Fenmarrow Water." },
    { spot: "s3", explain: "06:47 on a Tuesday is an ordinary start of day in Peterborough; the time is not a tell here." },
  ],
  auth: {
    sendingIp: "203.0.113.41",
    envelopeDomain: "fenmarrow-itdesk.com",
    fromDomain: "fenmarrow-itdesk.com",
    dkimDomain: "none",
    spfAuthorizes: true,
    dkimValid: false,
    spfAligned: true,
    dkimAligned: false,
    dmarcPolicy: "no record",
    dmarcResult: "none",
    explain:
      "Sending IP: the lowest gateway hop says 'Received: from mail.fenmarrow-itdesk.com (203.0.113.41)'; the Postfix hop below it is the attacker's own server talking to itself. " +
      "Envelope: Return-Path it-servicedesk@fenmarrow-itdesk.com. SPF: TXT fenmarrow-itdesk.com is 'v=spf1 ip4:203.0.113.41 -all', so 203.0.113.41 is authorised (pass), and the envelope domain equals the From domain (aligned). " +
      "DKIM: there is no DKIM-Signature header at all, so there is nothing to verify (none). " +
      "DMARC (RFC 9989): _dmarc.fenmarrow-itdesk.com returns nothing, so there is no policy and no DMARC result; the receiver falls back to its own filtering. Exchange Online still prints dmarc=bestguesspass with compauth reason 109 in the stamp: its own guess that the message would have passed had a record existed, not a DMARC result. " +
      "Every check is about the attacker's own domain: none of it says anything about fenmarrow-water.co.uk.",
  },
  actions: {
    required: ["purge_mailboxes", "block_url", "block_sender", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "genuine_go_ahead"],
  },
  skills: ["Checking who owns a sender domain (WHOIS)", "Outsourced services that mail from outside", "Brand-plus-word domains", "SPF pass on a domain that is not ours"],
  reference:
    "Mailbox-quota credential harvest that impersonates the victim's own IT department, one of the most reported internal-notice lures; " +
    "pattern described in CISA, NSA, FBI and MS-ISAC 'Phishing Guidance: Stopping the Attack Cycle at Phase One' (Oct 2023).",
};
