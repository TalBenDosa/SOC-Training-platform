import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "ergonomic-chair-sale",
  verdict: "spam",
  summary:
    "Unsolicited bulk advertising, not phishing. A real Hamburg office-supply shop (kadeo-supply.com, registered 2017) sends a sale through its email service provider, Sendrift, to 187 Kessring addresses, many of them role mailboxes (info@, einkauf@, karriere@) of the kind collected from a company's website. " +
    "The headers are clean and simple: Sendrift's server 198.51.100.202 handed the mail to us, the shop's own bounce subdomain is the envelope, SPF passes through the shop's include of Sendrift, the shop's DKIM signature verifies, and both align, so DMARC passes. " +
    "The tracking links end on the shop's own pages, nothing asks for a password, payment details or a download, and the unsubscribe works. So it is not an attack. " +
    "Spam or a wanted newsletter? The mail does not say why it was sent, so the records decide: our CRM has no customer, contact or newsletter sign-up for Kadeo, and Purchasing has no supplier, order, quote or catalogue subscription (office furniture is bought under a framework agreement with another supplier). Nobody here asked for this mailing. " +
    "Exchange Online gave it a bulk complaint level of 6, one point under the default bulk threshold of 7, so it reached the inbox. Junk it and tune the bulk filter (a threshold of 6 would have caught it), then tell the user; there is no incident.",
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
      spots: ["h2", "h3", "h4"], type: "bulk_marketing", weight: "bonus",
      explain: "The headers say what this is: Exchange Online gave it a bulk complaint level of 6 (BCL:6 in X-Microsoft-Antispam), and the sender marks it 'Precedence: bulk' with a one-click List-Unsubscribe. Those are the marks of a legal mass mailing, the evidence for a spam verdict.",
      proof: "Headers: X-Microsoft-Antispam BCL:6, Precedence: bulk, List-Unsubscribe and List-Unsubscribe-Post.",
    },
    {
      spots: ["e11", "e12"], type: "unsolicited_marketing", accept: ["bulk_marketing", "mass_recipients", "unusual_request"], weight: "bonus",
      explain: "The records answer the question the mail cannot: did anyone here ask for it? No customer, contact or newsletter sign-up in the CRM, and no supplier, order, quote or catalogue subscription in Purchasing. Bulk advertising that nobody agreed to receive is spam, even from a real shop.",
      proof: "Records: CRM search for Kadeo and kadeo-supply.com, 0 companies, 0 contacts, 0 sign-ups; Purchasing search, 0 suppliers, 0 orders, 0 subscriptions.",
    },
    {
      spots: ["e2", "e3", "e9", "t1"], type: "mass_recipients", weight: "bonus",
      explain: "info@, karriere@ and einkauf@ are role mailboxes that sit on the company website and in business listings. A sender who writes to them alongside 184 other addresses is working from a collected list, not from people who signed up.",
      proof: "Message trace: 187 recipients; Mail search: role mailboxes among them.",
    },
  ],
  decoys: [
    { spot: "e4", explain: "The same shop mailed the same user a month ago through the same provider: a regular marketing series, not a one-off campaign on a fresh domain. A repeat sender is not the same as a wanted sender; the records show nobody signed up." },
    { spot: "s4", explain: "Our banner marks every outside message. It says 'outside', not 'bad'." },
    { spot: "s11", explain: "The long click.kadeo-supply.com link is the shop's own click tracking through its email provider; the chain ends on www.kadeo-supply.com, an ordinary shop page." },
    { spot: "s16", explain: "The unsubscribe link goes to unsub.sendrift.net, the unsubscribe service of Sendrift, the email provider that sends for the shop (its privacy policy names Sendrift, and the mail left Sendrift's servers). Shops that mail through a provider often have the provider handle unsubscribes. It works with one click and asks for nothing; for a real, identifiable sender like this, unsubscribing is safe." },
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
    dmarcResult: "pass",
    explain:
      "Sending IP: the hop into our gateway is 'Received: from mta202.sendrift.net (198.51.100.202)', also CIP in X-Forefront-Antispam-Report. " +
      "SPF: Return-Path bounce-8f2kq7@bounce.kadeo-supply.com; TXT bounce.kadeo-supply.com is 'include:_spf.sendrift.net', which lists 198.51.100.200/29: 198.51.100.202 is authorised, pass. bounce.kadeo-supply.com and kadeo-supply.com share the organisational domain: aligned. " +
      "DKIM: d=kadeo-supply.com s=sr1, key published at sr1._domainkey.kadeo-supply.com: verifies, aligned with the From domain. " +
      "DMARC (RFC 9989): _dmarc.kadeo-supply.com p=none; both checks pass and align, so DMARC passes. A real sender with clean authentication can still be unwanted: authentication tells you who sent it, not whether you asked for it.",
  },
  actions: {
    required: ["mark_spam", "notify_user"],
    wrong: ["reset_credentials", "isolate_host", "block_hash", "genuine_go_ahead"],
  },
  clears: [
    { spots: ["h5", "h1", "h6"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "The Return-Path is on bounce.kadeo-supply.com, the shop's own subdomain, and the shop's SPF includes its email provider's range, so SPF passes aligned; the shop's DKIM signature verifies too. It is the shop's own mail, not someone posing as it." },
    { spots: ["s11", "s13", "s16"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "The offer links go through the shop's own click-tracking host and end on www.kadeo-supply.com, a shop domain registered in 2017; the unsubscribe link is on its email provider's domain sendrift.net, registered to Sendrift Ltd. since 2013. Nothing asks for a password, a card or a download: no attempt to steal or harm, so spam rather than an attack." },
  ],
  // R7 playtest: the light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: [], hosts: [] },
  skills: ["Spam versus phishing", "Spam versus a wanted newsletter: checking consent in the records", "Bulk complaint level (BCL)", "Email service provider tracking links", "List-Unsubscribe", "Proportionate response"],
  reference:
    "Unsolicited B2B bulk mail sent through email service providers to addresses collected from websites; Microsoft 'Bulk complaint level (BCL) in EOP' documentation; German UWG section 7 and the EU ePrivacy rules on unsolicited advertising (consent needed for email advertising).",
};
