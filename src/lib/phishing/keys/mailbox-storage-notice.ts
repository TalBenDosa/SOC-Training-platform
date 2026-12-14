import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "mailbox-storage-notice",
  verdict: "malicious",
  summary:
    "Credential phishing dressed as a Fenmarrow IT Service Desk storage notice. On the screen it is a believable notice: our blue IT look, a named greeting, the real extension 2250, a ticket number in our own INC format, a sensible request (archive older mail before the holiday change freeze) and a link that shows its own https address. " +
    "The one check that decides it is the domain lookup. The sender and the storage page live on fenmarrow-itdesk.com, registered on 5 December through a retail registrar with the owner hidden, on rented hosting in the Netherlands. Fenmarrow Water Ltd. has owned fenmarrow-water.co.uk since 2001; a service desk we run or pay for would not send from a three-day-old domain registered by nobody we know. " +
    "The rest agrees: our gateway logged it as anonymous mail from the internet, sent by a PHP mailing script; the same notice reached 46 of our mailboxes within two minutes, the service desk's own mailbox among them; and the storage page is a sign-in form, pre-filled with the reader's address, that posts the password to fenmarrow-itdesk.com. " +
    "Three people opened it and nobody posted the form. Purge the copies, block the domain at the gateway and the proxy, and tell the three who opened it.",
  indicators: [
    {
      spots: ["w1", "s1", "s11", "s12", "e1", "e2", "e3", "e12", "e13", "e5", "e6", "e7", "e8", "e9", "e10"], type: "new_domain", weight: "required", decides: true,
      explain: "The domain lookup decides who sent it. fenmarrow-itdesk.com was registered on 5 December, privacy-masked, through a retail registrar, with a free certificate from the next day. Our own domain, fenmarrow-water.co.uk, is registered to Fenmarrow Water Ltd. since 2001. A brand-plus-word name could belong to an outsourced desk; a three-day-old one with a hidden owner does not.",
      proof: "Domain lookup / WHOIS fenmarrow-itdesk.com: registered 2026-12-05, NameSilo, REDACTED FOR PRIVACY; certificate Let's Encrypt from 2026-12-06. fenmarrow-water.co.uk: 2001-06-19, Fenmarrow Water Ltd.",
    },
    {
      spots: ["s11", "s12"], type: "credential_request", weight: "required",
      explain: "The 'storage page' is a sign-in form with the reader's address already filled in. Archiving mail never needs your password on another site; our own mailbox settings are reached through the normal sign-in.",
      proof: "URLs tool: the storage link redirects to /mailbox/signin, a 'Sign in to Fenmarrow Water' form with the address pre-filled that posts to https://portal.fenmarrow-itdesk.com/mailbox/auth.php.",
    },
    {
      spots: ["s4", "h2", "s1"], type: "external_origin", weight: "bonus",
      explain: "The notice claims to be from our IT Service Desk, but it came from the internet as an anonymous sender, and Outlook says so in the banner. Mail from outside services is common (suppliers, SaaS tools), so the banner alone is a weak signal; the owner of the domain is what decides.",
      proof: "Headers: AuthAs Anonymous, CrossTenant-FromEntityHeader Internet, first hop mail.fenmarrow-itdesk.com (203.0.113.41).",
    },
    {
      spots: ["s1", "s11", "s12", "e1", "e2", "e3", "e12", "e13", "e5", "e6", "e7", "e8", "e9", "e10"], type: "lookalike_domain", weight: "bonus",
      explain: "fenmarrow-itdesk.com puts our name in front of a word that fits the story. Companies do register names like this for outside services, which is why the name alone is only a reason to look it up.",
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
      explain: "Our IT notices are sent by our own systems inside the tenant, not by a PHP mailing script on a rented server.",
      proof: "X-Mailer: PHPMailer 6.9.1.",
    },
    {
      spots: ["e5", "e6", "e7", "e8", "e9", "e10"], type: "user_clicked", weight: "bonus",
      explain: "Three people opened the page from the mail (GET rows from their own workstations). Opening gives nothing away and none of them posted the form, but they are the people to tell and to watch.",
    },
  ],
  decoys: [
    { spot: "h6", explain: "Our gateway's stamp says spf=pass and dmarc=bestguesspass for fenmarrow-itdesk.com. Nothing here fails: the sender's own domain publishes SPF and no DMARC record, and the mail came from its server. A pass proves only which domain sent it; who owns that domain is the next question, and the domain lookup answers it." },
    { spot: "e4", explain: "A genuine service-desk mail from inside our tenant the day before: the From domain is our own, the Message-ID was written by our own Exchange Online. It shows what a real Fenmarrow IT notice looks like, not a tell against this one." },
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
    wrong: ["close_tune_detection", "release_message", "mark_spam"],
  },
  skills: ["Checking who owns a sender domain (WHOIS)", "Internal IT notices that come from outside", "Brand-plus-word domains", "SPF pass on a domain that is not ours"],
  reference:
    "Mailbox-quota credential harvest that impersonates the victim's own IT department, one of the most reported internal-notice lures; " +
    "pattern described in CISA, NSA, FBI and MS-ISAC 'Phishing Guidance: Stopping the Attack Cycle at Phase One' (Oct 2023).",
};
