import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "emergency-contacts-check",
  verdict: "legitimate",
  summary:
    "A genuine HR notice from the association's own People Team. It uses the words a lure uses ('Action required', a Friday deadline, a big button, a reminder from the line manager), and that is why it was reported. " +
    "Three checks a beginner can make settle it. First, the sender is our own mailbox, people@ardveigh-housing.org.uk, sent from Google's servers for our own Workspace tenant (mail-sor-f41.google.com, 209.85.220.41), " +
    "and our gateway's stamp says SPF, DKIM and DMARC all pass for ardveigh-housing.org.uk; there is no outside-sender banner because it never came from outside. " +
    "Second, the button and the link both go to people.ardveigh-housing.org.uk, our own domain (registered to the association since 2009); the page there only offers 'Sign in with your Ardveigh account' and has no password box of its own. " +
    "Third, Mail search shows the People Team announced this check to all staff on 1 December (the message says the personal email will come on Tuesday 8 December from people@) and the staff bulletin of 4 December repeated it. " +
    "Release the message back to her inbox and tell her it is genuine; thank her for checking, and point her to the 1 December announcement. Purging, blocking or resetting would break a real HR process for 384 colleagues. One engine notes spam reports on the sending address 209.85.220.41: it is one of Google's shared outbound relays, which carry mail for many senders and collect reports about all of them. A note on a shared relay says nothing about this message; the passing, aligned stamp and the announcement do.",
  indicators: [],
  decoys: [
    { spot: "s5", explain: "'Action required' is how HR and IT notices are written. A banner like this is a reason to check, not a verdict: the sender, the stamp and the link decide." },
    { spot: "s7", explain: "A deadline is normal for a yearly HR task. A lure uses a deadline to rush you; here the date matches the 1 December announcement, which gave the same week." },
    { spot: "s8", explain: "The button looks like every 'click here' you are warned about, but hovering it shows people.ardveigh-housing.org.uk/me/emergency-contacts, our own portal." },
    { spot: "s13", explain: "The privacy-notice link goes to www.ardveigh.org.uk, not to the staff mail domain. Domain lookup shows ardveigh.org.uk registered to Ardveigh Housing Association since 2021, on the same name servers and hosting as ardveigh-housing.org.uk, and the URLs tool shows a plain notice page. Many organisations run their public website on one name and staff mail on another; a footer domain that differs from the sender proves nothing on its own." },
    { spot: "s10", explain: "A reminder from your line manager is not a threat of loss or penalty. The announcement of 1 December said the same thing in advance." },
  ],
  auth: {
    sendingIp: "209.85.220.41",
    envelopeDomain: "ardveigh-housing.org.uk",
    fromDomain: "ardveigh-housing.org.uk",
    dkimDomain: "ardveigh-housing.org.uk",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "quarantine",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com' is the hop into our mail system; it is Google's own outbound server for mail our users send, so even internal mail shows it. " +
      "SPF: Return-Path people@ardveigh-housing.org.uk; TXT 'v=spf1 include:_spf.google.com -all', and _spf.google.com lists 209.85.128.0/17, which holds 209.85.220.41: pass, and the envelope domain is the From domain, so aligned. " +
      "DKIM: d=ardveigh-housing.org.uk s=google, key published at google._domainkey.ardveigh-housing.org.uk; the signature verifies and d= is the From domain: aligned. " +
      "DMARC (RFC 9989): _dmarc.ardveigh-housing.org.uk p=quarantine; both aligned checks pass, so DMARC passes. Our gateway's Authentication-Results (mx.google.com) says the same.",
  },
  actions: {
    required: ["release_message", "notify_user"],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "reset_credentials", "mark_spam"],
  },
  clears: [
    {
      spots: ["s1", "h1", "h2", "h3", "h5"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "The sender is our own people@ mailbox. Our gateway's stamp (Authentication-Results from mx.google.com) shows spf=pass, dkim=pass and dmarc=pass for ardveigh-housing.org.uk, and the mail came from Google's server for our own Workspace users. No outside-sender banner, because it never came from outside.",
    },
    {
      spots: ["s9", "s8", "w1", "w4"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "Both links go to people.ardveigh-housing.org.uk. Domain lookup: ardveigh-housing.org.uk belongs to Ardveigh Housing Association since 2009. The footer's privacy notice is on ardveigh.org.uk, the association's public website, registered to it since 2021 on the same name servers. The URLs tool lands on our own portal's sign-in page, which only offers 'Sign in with your Ardveigh account' and has no password box of its own.",
    },
    {
      spots: ["e4", "e5"], reason: "expected_by_user", accept: ["known_thread"],
      explain: "Mail search: the People Team announced the check to all staff on 1 December and said a personal email from people@ardveigh-housing.org.uk would come on Tuesday 8 December; the staff bulletin of 4 December repeated it. The message she reported is exactly what staff were told to expect.",
    },
  ],
  skills: [
    "Internal mail that sounds urgent",
    "Reading our own gateway's authentication stamp",
    "Checking where a button really goes",
    "Finding the announcement that explains a message",
    "Releasing a reported message and closing the report",
  ],
  reference:
    "Over-reporting of genuine internal notices is a large share of every reported-message queue once staff are trained to look for urgency (vendor reporting on user-reported phishing, for example the APWG and security-awareness vendors' 2024 and 2025 reports: most reported messages are not phishing). HR self-service checks of emergency contacts are a routine yearly task. Organisation, people and portal are fictional.",
};
