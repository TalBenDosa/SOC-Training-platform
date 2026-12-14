import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "sign-in-app-activation",
  verdict: "legitimate",
  summary:
    "A genuine Loqvane re-activation mail. Waterschap Lindemaas is moving its two-step sign-in to a new Loqvane configuration under an approved change, and Loqvane mailed every user an activation code. " +
    "It looks exactly like the copies phishing kits make of this mail (QR code, lock-out deadline, [EXTERNAL] banner, first-contact tip, footer links to the vendor's and the organisation's sites), which is the point: the look decides nothing. " +
    "The tools do. It was sent by Loqvane's own server mta-03.notify.loqvane.io (192.0.2.163, inside loqvane.io's SPF range, AS64639 Loqvane B.V.), signed d=loqvane.io and passes DMARC aligned under p=reject. loqvane.io belongs to Loqvane B.V. since 2015. " +
    "The QR code holds a loqvane:// activation link that only the Loqvane app opens, not a web address. The mail's reference ICT-SEC-2026-0937 is an approved change with this exact window and sender; ICT announced it on the intranet and to all staff on 3 December; and the Loqvane admin console, opened by typing its address, shows campaign RC-2026-12 started by ICT at 08:45, with every re-activation so far done by app scan on the user's own registered phone from the authority's network. " +
    "Response: tell e.vermeulen it is genuine and that she can re-activate from inside the Loqvane app as the intranet notice says.",
  indicators: [],
  decoys: [
    { spot: "s11", explain: "A lock-out deadline is part of Loqvane's real campaign template and matches the change window (17 December 17:00). A deadline is not an attack by itself." },
    { spot: "s10", explain: "Loqvane's genuine activation mail carries a QR code. Decoded, it is a loqvane:// link that only the app opens, as the intranet notice says." },
    { spot: "s5", explain: "Staff get a Loqvane mail once a year at most, so the first-contact tip shows on the genuine sender too." },
    { spot: "s4", explain: "Loqvane mails from outside the authority, so the [EXTERNAL] banner is on every genuine Loqvane mail (the intranet notice says so)." },
    { spot: "s2", explain: "A deadline in the subject is how Loqvane's campaign template reads. It matches the change window." },
    { spot: "s17", explain: "The footer link goes to Loqvane's own site. Footer links decide nothing either way; copies keep them too." },
    { spot: "s18", explain: "The Service Desk link goes to the authority's own site, as the template does for every customer. Footer links decide nothing either way." },
  ],
  clears: [
    { spots: ["h5", "h4"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "Our gateway's stamp: SPF passes for notify.loqvane.io (192.0.2.163 is in its range), DKIM passes with d=loqvane.io, and DMARC passes aligned under loqvane.io's p=reject. Only Loqvane's own servers and keys can do that for loqvane.io." },
    { spots: ["h3"], reason: "real_infrastructure", accept: ["aligned_auth", "brand_owned_domain"],
      explain: "The hop into our gateway is mta-03.notify.loqvane.io (192.0.2.163), AS64639 Loqvane B.V., with matching reverse DNS, fed by Loqvane's internal notifier. It is Loqvane's own mail system, not a rented server." },
    { spots: ["w1"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "WHOIS: loqvane.io registered 2015-02-10 to Loqvane B.V., on its own name servers. The sender sits under the vendor's own domain." },
    { spots: ["e10"], reason: "approved_change", accept: ["expected_by_user"],
      explain: "The mail's reference ICT-SEC-2026-0937 is an approved change (board 2026-11-24) for this move, with this window, this sender and this deadline, and it says the code is scanned inside the app." },
    { spots: ["e11", "e4"], reason: "expected_by_user", accept: ["approved_change"],
      explain: "ICT announced the re-activation on the intranet and to all staff on 3 December: a mail from Loqvane with a QR code on 8 December, scanned from inside the Loqvane app." },
    { spots: ["e12"], reason: "sender_portal_confirms", accept: ["approved_change"],
      explain: "The Loqvane admin console, opened by typing its address, shows campaign RC-2026-12 started by ict-beheer at 08:45 and linked to the change; 1,086 mails sent from no-reply@notify.loqvane.io, and none of the re-activations came from a web session." },
    { spots: ["e5", "e6", "e7"], reason: "usual_pattern", accept: ["approved_change"],
      explain: "The re-activations so far are colleagues' own registered phones, scanned in the app, from the authority's own network in Roermond; their sign-ins afterwards go through on the same phones." },
  ],
  auth: {
    sendingIp: "192.0.2.163",
    envelopeDomain: "notify.loqvane.io",
    fromDomain: "notify.loqvane.io",
    dkimDomain: "loqvane.io",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mta-03.notify.loqvane.io (192.0.2.163)' is the hop into our gateway (CIP 192.0.2.163); below it is Loqvane's internal notifier (10.40.8.22). " +
      "SPF: Return-Path bounce-r7k2m9@notify.loqvane.io; TXT notify.loqvane.io 'v=spf1 ip4:192.0.2.160/28 -all' covers .163: pass, and the same domain as From: aligned. " +
      "DKIM: d=loqvane.io s=lq2026, key published at lq2026._domainkey.loqvane.io, signature verifies; loqvane.io is the organisational domain of notify.loqvane.io: aligned (relaxed). " +
      "DMARC (RFC 9989): no record at _dmarc.notify.loqvane.io, so the organisational domain's '_dmarc.loqvane.io p=reject' applies; both aligned checks pass: pass.",
  },
  actions: {
    required: [{ action: "notify_user", alt: ["genuine_go_ahead"] }],
    wrong: ["purge_mailboxes", "block_sender", "block_url", "reset_credentials", "report_brand"],
  },
  scope: { recipients: [], accounts: [], hosts: [] },
  skills: ["Recognising a vendor's real mail when it looks like the copies", "Aligned DKIM and SPF on a vendor's mail subdomain", "Decoding a QR code before judging it", "Correlating a notice with a change record and the vendor console"],
  reference:
    "Genuine MFA re-registration campaigns (moving tenants, enabling number matching) are announced by IT and sent by the MFA vendor from its own domain; validating them by sending infrastructure, the decoded QR payload and the organisation's change record follows NIST SP 800-61r3 triage guidance. The same template is what QR-code MFA re-registration lures copy (APWG Phishing Activity Trends Report Q1 2025). Brand and organisation are fictional.",
};
