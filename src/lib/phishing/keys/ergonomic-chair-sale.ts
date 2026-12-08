import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "ergonomic-chair-sale",
  verdict: "spam",
  summary:
    "Unsolicited bulk advertising, not phishing. A real Hamburg office-supply shop sends a sale through an email service provider to 312 GlobalLogis addresses scraped from directories. " +
    "SPF, DKIM and DMARC all pass and align on kadeo-supply.com (registered 2017), the tracking links end on the shop's own pages, nothing asks for a password, payment details or a download, " +
    "and the unsubscribe works. Microsoft scored it bulk (BCL 6), just under the junk threshold. The right response is to junk it and tune the bulk filter, then tell the user; there is no incident.",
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
    { spot: "h1", explain: "DMARC passes and aligns on kadeo-supply.com: the mail really comes from the shop it names." },
    { spot: "s5", explain: "The first-contact tip only says nobody here has mailed with this sender before; it is not a verdict." },
  ],
  actions: {
    required: ["mark_spam", "notify_user"],
    wrong: ["reset_credentials", "isolate_host", "block_hash"],
  },
  reference:
    "Unsolicited B2B bulk mail sent through email service providers; Microsoft 'Bulk complaint level (BCL) in EOP' documentation; German UWG section 7 and the EU ePrivacy rules on unsolicited advertising.",
};
