import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "fintech-forum-programme",
  verdict: "legitimate",
  summary:
    "A genuine conference newsletter from an organiser the reporter registered with last year. It is sent through an email service provider: the Return-Path is a bounce subdomain of the " +
    "organiser's domain, the mail carries two DKIM signatures (the organiser's, aligned with From, and the provider's), SPF passes for the bounce domain and DMARC passes. Every link goes " +
    "through the organiser's own click-tracking host and ends on alpinefintechforum.ch, a domain from 2016 with a certificate that covers the tracking host. The external banner, " +
    "the long encoded links and the early-bird deadline are normal for marketing mail. Tell the user it is fine and close the report.",
  indicators: [],
  decoys: [
    { spot: "s4", explain: "Our transport rule puts this banner on every outside message. It says 'outside', not 'bad'." },
    { spot: "s11", explain: "The long click.alpinefintechforum.ch link is the organiser's tracking redirector (CNAME to its email provider). The URL tool shows it ends on the organiser's registration page." },
    { spot: "s10", explain: "Same tracking redirector; it lands on the organiser's programme page." },
    { spot: "s12", explain: "An early-bird date is a normal sales deadline. Pressure alone, with no request for credentials or a payment change, is not a tell." },
    { spot: "h4", explain: "Return-Path differs from From by design: bounces go to a subdomain of the same organisation, and DMARC still aligns." },
  ],
  actions: {
    required: ["notify_user"],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "reset_credentials", "isolate_host"],
  },
  reference:
    "Legitimate marketing mail sent through an email service provider (click tracking, VERP bounce domain, double DKIM signature, List-Unsubscribe one-click per RFC 8058). Over-reporting of such mail is a large share of every reported-phish queue.",
};
