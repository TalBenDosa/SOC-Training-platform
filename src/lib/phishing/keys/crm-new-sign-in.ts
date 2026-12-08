import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "crm-new-sign-in",
  verdict: "legitimate",
  summary:
    "A genuine new-device notice from Corvana. The mail comes from Corvana's own sending host (192.0.2.66, inside the notify.corvana.com SPF range), is DKIM-signed by corvana.com " +
    "and passes DMARC with relaxed alignment for the notify subdomain under a p=reject policy. Its links go through Corvana's own tracking host and end on app.corvana.com and help.corvana.com. " +
    "Most important, the facts in the notice match our own records: the sign-in came from 198.51.100.220, the Tel Aviv office NAT address, at 07:41 UTC, the minute Okta logged Dana's " +
    "SSO sign-in with an approved push from the new MacBook IT gave her on Monday. A new browser on a new laptop is exactly what this notice exists for. No action on the account is needed.",
  indicators: [],
  decoys: [
    { spot: "s13", explain: "'Secure your account now' is standard wording in real security notices. The decision rests on the facts in the table, which match our Okta log and office IP." },
    { spot: "s14", explain: "The button goes through links.corvana.com, Corvana's own click-tracking host, and ends on app.corvana.com. A tracking redirect on the brand's own domain is normal." },
    { spot: "s9", explain: "198.51.100.220 is our own Tel Aviv office egress address (FortiGate NAT). The sign-in came from inside the office." },
    { spot: "s7", explain: "'A device we haven't seen before' is true: Dana received a replacement MacBook on Monday, so the browser is new to Corvana." },
    { spot: "s17", explain: "The help link also uses Corvana's tracking host and lands on help.corvana.com." },
  ],
  actions: {
    required: ["notify_user"],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "isolate_host"],
  },
  reference:
    "Genuine new-device sign-in notifications sent by SaaS vendors; the analyst skill is the correlation of the notice's IP and time with the IdP sign-in log and company egress, as in NIST SP 800-61r3 triage guidance on validating alerts before escalation.",
};
