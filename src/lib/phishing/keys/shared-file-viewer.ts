import type { PhishKey } from "../types";

const BASE = "https://www.alpstein-vv.ch/wp-content/uploads/2026/12/portal";
const PAGE = `${BASE}/view.html?doc=7Kq2mX9aRb&u=a.fauvel%40fondation-aubrelle.org`;
const FORM_ACTION = `${BASE}/auth.php`;
const U = "a.fauvel@fondation-aubrelle.org";

export const key: PhishKey = {
  id: "shared-file-viewer",
  verdict: "malicious",
  summary:
    "Browser-in-the-browser credential phishing hosted on a partner's own website and sent from the partner's own mailbox. Nothing on the surface is new or foreign: the mail came from Marco Brunner's real Exchange Online mailbox at alpstein-vv.ch (SPF, DKIM and DMARC pass, the same mailbox server as his genuine November report), " +
    "and the link points to www.alpstein-vv.ch, registered in 2009, with a valid certificate and a clean reputation apart from one engine that saw one URL under /wp-content/uploads/ today. The site was broken into and a kit was uploaded to its uploads folder; the asset manager has no client portal (its own contact page and our CRM record: reports come as PDF attachments). " +
    "What decides it is in the page source and the proxy. 'Continue with Aubrelle SSO' opens no window: it un-hides div#sso-window, drawn with a title bar, a padlock and the address of our real sign-in. The form inside posts to auth.php on the partner's site, not to login.fondation-aubrelle.org, and it asks for a password, which our sign-in policy has not accepted since May 2025 (FIDO2 keys only). " +
    "The proxy joins the two: at 10:24:12 a.fauvel's browser sent a 71-byte POST to that same auth.php and was sent on to the partner's homepage (her 'it went to their homepage'). Her password left the browser. It cannot sign in to our Okta, but the directory still uses it for staff Wi-Fi and the HR portal, so reset it. " +
    "Nobody else is exposed: s.garnier's copy was held by the strict anti-spam policy and never reached her, and no other proxy row reaches the site. Block the kit's URLs, purge her copy and tell the partner both the mailbox and the website are compromised. A temporary block of that one sender address until the partner confirms the mailbox is clean is reasonable but optional; never the whole alpstein-vv.ch domain, which still sends genuine work.",
  indicators: [
    {
      spots: ["s9", "s10"], type: "fake_browser_ui", weight: "required", decides: true,
      explain: "The 'window' is part of the page. A real pop-up is a separate browser window you can drag outside the page and whose address bar you can click and edit; this one is an element of the partner's web page that only looks like a window.",
      proof: "Page source: div#sso-window with a drawn title bar (win-titlebar), a drawn padlock and the address as text in span.win-url, hidden until the button is pressed; URLs tool: pressing the button opens no new window and no request goes to login.fondation-aubrelle.org.",
    },
    {
      spots: ["s12", "e6"], type: "form_offsite", accept: ["credentials_submitted"], weight: "required", decides: true,
      explain: "The window shows login.fondation-aubrelle.org, but the form sends the username and password to auth.php in the partner site's uploads folder. Our own sign-in never posts anywhere but our identity provider.",
      proof: "Page source: <form method=\"post\" action=\"https://www.alpstein-vv.ch/wp-content/uploads/2026/12/portal/auth.php\">; the URLs tool lists the same form target for the button's page.",
    },
    {
      spots: ["e6"], type: "credentials_submitted", accept: ["form_offsite", "credential_request"], weight: "required", decides: true,
      explain: "Her browser sent the form: a POST with a 71-byte body to the kit's auth.php at 10:24:12, answered with a redirect to the partner's homepage. That is the password leaving the browser, and it is why the page 'went to their homepage without showing the document'.",
      proof: "Proxy row 10:24:12: POST auth.php, 302, sent 71 B, Location https://www.alpstein-vv.ch/, from WKS-AU-012; no POST from any other user.",
    },
    {
      spots: ["s14"], type: "unusual_request", accept: ["credential_request"], weight: "required",
      explain: "Our real sign-in asks for a username and a FIDO2 key touch, never a password. A Fondation Aubrelle sign-in box that wants a password is not ours.",
      proof: "Records: the authentication policy 'All staff' accepts only FIDO2 since 2025-05-12; URLs tool: the genuine login.fondation-aubrelle.org page has no password field.",
    },
    {
      spots: ["e12"], type: "unusual_request", accept: ["call_to_action", "compromised_sender"], weight: "bonus",
      explain: "The partner sends its reports as PDF attachments and takes sign-offs by reply; this mail sends a link to a 'client portal' the partner does not have. A change in how a known contact works is worth a call to a known number.",
      proof: "Records: CRM partner record, document exchange by PDF attachment; URLs tool: the partner's contact page has no portal or sign-in link.",
    },
    {
      spots: ["s1"], type: "compromised_site", weight: "bonus",
      explain: "www.alpstein-vv.ch is the partner's real website: registered in 2009, a valid certificate, a clean reputation. The page sits in wp-content/uploads/2026/12/portal, the WordPress media folder, where no owner builds a client portal: someone broke into the site and uploaded the kit. The old domain is not the tell; the path and the page source are.",
    },
    {
      spots: ["s4"], type: "compromised_sender", accept: ["unusual_request"], weight: "bonus",
      explain: "Marco Brunner is a real contact at the partner, and the mail came from his real mailbox (the same Exchange Online mailbox server as his genuine report, with SPF, DKIM and DMARC passing). His mailbox is in someone else's hands: it now sends a portal link where he always attached PDFs. Warn his firm by phone.",
    },
    {
      spots: ["s13"], type: "prefilled_victim", weight: "bonus",
      explain: "The username is already filled in from the u= parameter of the link: the page was built for a.fauvel, which also tells you whoever sent it knew who would receive it.",
    },
  ],
  decoys: [
    { spot: "e13", explain: "s.garnier's copy was held by the strict anti-spam policy of the finance group (SCL 6). A spam score is not proof either way, and the held copy never reached her: she is not a recipient to scope and has nothing to reset." },
    { spot: "s17", explain: "The Datenschutz link goes to the partner's real privacy page. The kit sits on the partner's own site, so its real links work and prove nothing." },
    { spot: "s15", explain: "Ext. 4100 is our real IT Service Desk number, copied from public material." },
    { spot: "s5", explain: "Share links that expire are a normal document-sharing feature." },
  ],
  clears: [
    {
      spots: ["e8", "e11"], reason: "usual_pattern",
      explain: "a.fauvel's own sign-in at 08:02 with her FIDO2 key from the Lyon office address, and her Microsoft 365 SSO at 09:47 in the same session. No sign-in for her came from anywhere else after the POST: the key protects the Okta sign-in, which is why the password reset is about the directory uses that still accept it.",
    },
    {
      spots: ["e14"], reason: "known_thread", accept: ["real_infrastructure"],
      explain: "His genuine 1 December report came from the same mailbox server (ZR0P278MB1294). The contact is real and so is the mailbox; the change is in what the mailbox sends, which points to a takeover on the partner's side.",
    },
  ],
  actions: {
    required: [
      { action: "block_url", targets: [PAGE, FORM_ACTION] },
      { action: "reset_credentials", targets: [U], wrongTargets: ["s.garnier@fondation-aubrelle.org", "l.perrin@fondation-aubrelle.org"] },
      "check_clicks",
      "purge_mailboxes",
      "notify_partner",
      { action: "block_sender", targets: ["m.brunner@alpstein-vv.ch"], wrongTargets: ["alpstein-vv.ch"], optional: true },
    ],
    wrong: ["isolate_host"],
  },
  scope: {
    recipients: [U],
    accounts: [U],
    hosts: [],
  },
  skills: [
    "Browser-in-the-browser windows in the page source",
    "Compromised legitimate websites as phishing hosts (old domain, valid certificate, clean reputation)",
    "Joining the page's form target with the user's proxy POST",
    "Compromised partner mailboxes: authentication passes, the process changes",
    "Matching a sign-in page against the organisation's real sign-in method",
  ],
  reference:
    "Browser-in-the-browser technique published by mr.d0x ('Browser In The Browser (BITB) Attack', March 2022) and seen in the wild in Ghostwriter campaigns reported by Google TAG (2022); phishing kits uploaded to compromised WordPress sites, which keep the site's age, certificate and reputation (APWG Phishing Activity Trends reports on compromised domains; Sucuri and Wordfence annual website threat reports); " +
    "delivery from a compromised partner mailbox as in Microsoft Threat Intelligence reporting on multi-stage AiTM and BEC chains (2023). Organisations and people are fictional.",
};
