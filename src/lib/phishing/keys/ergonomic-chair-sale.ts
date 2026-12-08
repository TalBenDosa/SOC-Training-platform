import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "ergonomic-chair-sale",
  verdict: "spam",
  summary:
    "Unsolicited bulk advertising, not phishing. A real Hamburg office-supply shop (kadeo-supply.com, registered 2017) sends a sale through its email service provider, Sendrift, to 312 GlobalLogis addresses taken from directories. " +
    "The headers are clean and simple: Sendrift's server 198.51.100.202 handed the mail to us, the shop's own bounce subdomain is the envelope, SPF passes through the shop's include of Sendrift, the shop's DKIM signature verifies, and both align, so DMARC passes. " +
    "The tracking links end on the shop's own pages, nothing asks for a password, payment details or a download, and the unsubscribe works. The gateway scored it bulk (BCL 6). Junk it and tune the bulk filter, then tell the user; there is no incident.",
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
    { spot: "h1", explain: "mta202.sendrift.net (198.51.100.202) is the shop's email service provider. A shop sending through a provider is normal, and the provider's range is in the shop's SPF record." },
    { spot: "h5", explain: "The Return-Path is the shop's bounce subdomain, bounce.kadeo-supply.com; it shares the organisational domain kadeo-supply.com with the From address, so SPF is aligned." },
    { spot: "s5", explain: "The first-contact tip only says nobody here has mailed with this sender before; it is not a verdict." },
  ],
  auth: {
    sendingIp: "198.51.100.202",
    envelopeDomain: "bounce.kadeo-supply.com",
    fromDomain: "kadeo-supply.com",
    dkimDomain: "kadeo-supply.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcPass: true,
    explain:
      "Sending IP: the hop into our gateway is 'Received: from mta202.sendrift.net (198.51.100.202)', also CIP in X-Forefront-Antispam-Report. " +
      "SPF: Return-Path bounce-8f2kq7@bounce.kadeo-supply.com; TXT bounce.kadeo-supply.com is 'include:_spf.sendrift.net', which lists 198.51.100.200/29: 198.51.100.202 is authorised, pass. bounce.kadeo-supply.com and kadeo-supply.com share the organisational domain: aligned. " +
      "DKIM: d=kadeo-supply.com s=sr1, key published at sr1._domainkey.kadeo-supply.com: verifies, aligned with the From domain. " +
      "DMARC: _dmarc.kadeo-supply.com p=none; both checks pass and align, so DMARC passes. A real sender with clean authentication can still be unwanted: authentication tells you who sent it, not whether you asked for it.",
  },
  actions: {
    required: ["mark_spam", "notify_user"],
    wrong: ["reset_credentials", "isolate_host", "block_hash"],
  },
  reference:
    "Unsolicited B2B bulk mail sent through email service providers; Microsoft 'Bulk complaint level (BCL) in EOP' documentation; German UWG section 7 and the EU ePrivacy rules on unsolicited advertising.",
};
