import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "ergonomic-chair-sale",
  verdict: "spam",
  summary:
    "Unsolicited bulk advertising, not phishing. A real Hamburg office-supply shop (kadeo-supply.com, registered 2017) sends a sale through an email service provider to 312 GlobalLogis addresses scraped from directories. " +
    "This copy went to a.weber's old gl-spedition.de address and was forwarded by the old mail host, Kornwerk, which also appended a footer. That breaks authentication honestly: " +
    "our gateway saw Kornwerk's relay (192.0.2.47), which is not in the shop's SPF; the footer changed the body, so the shop's DKIM signature no longer verifies; with neither aligned check passing, DMARC fails, " +
    "and the shop's p=none policy tells us to deliver anyway. The 297 copies sent straight to @globallogis.de entered from the provider itself. The tracking links end on the shop's own pages, " +
    "nothing asks for a password, payment details or a download, and the unsubscribe works. Microsoft scored it bulk (BCL 6). Junk it and tune the bulk filter, then tell the user; there is no incident.",
  indicators: [
    {
      spots: ["s9"], type: "too_good", weight: "bonus",
      explain: "'Up to 60% off' is ordinary sales language. It marks the mail as advertising; on its own it does not make it dangerous.",
    },
    {
      spots: ["s12", "s2"], type: "urgency", weight: "bonus",
      explain: "'This week only' is a sales deadline. Notice it, then check what the mail actually asks you to do: here only to shop.",
    },
    {
      spots: ["s15", "h4"], type: "mass_recipients", weight: "bonus",
      explain: "Addresses taken from a directory and 'Precedence: bulk' mark a mass mailing nobody here signed up for: that is what makes it spam.",
      proof: "Message trace: 312 recipients; header Precedence: bulk, BCL 6.",
    },
  ],
  decoys: [
    { spot: "s4", explain: "Our banner marks every outside message. It says 'outside', not 'bad'." },
    { spot: "s11", explain: "The long click.kadeo-supply.com link is the shop's own click tracking through its email provider; the chain ends on www.kadeo-supply.com, an ordinary shop page." },
    { spot: "s16", explain: "The unsubscribe link goes to the sender's own domain and works with one click. For a real, identifiable sender like this, unsubscribing is safe." },
    { spot: "h1", explain: "The mail entered our gateway from relay03.kornwerk-mail.de (192.0.2.47), the forwarding host of the old gl-spedition.de mailboxes, not from the shop's provider. SPF fails because of the forward, not because the sender is forged: the hop below shows mta202.sendrift.net handing it to Kornwerk." },
    { spot: "h6", explain: "Kornwerk added a footer to the body while forwarding. DKIM signs a hash of the body (bh=), so any change after signing makes the signature fail. That is why DKIM does not verify on this copy." },
    { spot: "s19", explain: "The footer is Kornwerk's forwarding notice, added by our own legacy mail host. It explains the DKIM failure; it is not part of the sender's message." },
    { spot: "h7", explain: "X-Original-To shows the old gl-spedition.de address the shop had from a directory. The forward to globallogis.de is our own configuration." },
    { spot: "h5", explain: "The Return-Path is the shop's bounce subdomain at its email provider; bounce.kadeo-supply.com is aligned with kadeo-supply.com under relaxed alignment. Its SPF fails here only because the last hop was the forwarder." },
    { spot: "s5", explain: "The first-contact tip only says nobody here has mailed with this sender before; it is not a verdict." },
  ],
  auth: {
    sendingIp: "192.0.2.47",
    envelopeDomain: "bounce.kadeo-supply.com",
    fromDomain: "kadeo-supply.com",
    dkimDomain: "kadeo-supply.com",
    spfAuthorizes: false,
    dkimValid: false,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcPass: false,
    explain:
      "Sending IP: the hop into Microsoft is 'Received: from relay03.kornwerk-mail.de (192.0.2.47)'. SPF is always checked against the server that handed the mail to us, which here is the forwarder; the original sender mta202.sendrift.net (198.51.100.202) is two hops lower. " +
      "SPF: Return-Path bounce-8f2kq7@bounce.kadeo-supply.com (Kornwerk forwards without rewriting it); TXT bounce.kadeo-supply.com is 'include:_spf.sendrift.net', which lists 198.51.100.200/29 only: 192.0.2.47 is not authorised, fail. The domain is aligned with kadeo-supply.com, but a failed check cannot pass DMARC. " +
      "DKIM: d=kadeo-supply.com s=sr1; the key is published at sr1._domainkey.kadeo-supply.com, but X-Kornwerk-MailGuard says footer=added and the body ends with Kornwerk's footer: the body no longer matches bh=, so the signature fails (aligned, but not valid). " +
      "DMARC: _dmarc.kadeo-supply.com p=none; no aligned pass, so DMARC fails, and p=none means deliver and report. A forward that rewrites nothing and changes the body produces exactly this pattern; compare it with the 297 direct copies.",
  },
  actions: {
    required: ["mark_spam", "notify_user"],
    wrong: ["reset_credentials", "isolate_host", "block_hash"],
  },
  reference:
    "Unsolicited B2B bulk mail sent through email service providers; Microsoft 'Bulk complaint level (BCL) in EOP' documentation; German UWG section 7 and the EU ePrivacy rules on unsolicited advertising.",
};
