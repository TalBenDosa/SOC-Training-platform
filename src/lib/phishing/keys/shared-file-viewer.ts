import type { PhishKey } from "../types";

const BASE = "https://www.alpstein-vv.ch/portal/dokumente";
const PAGE = `${BASE}/view.html?doc=7Kq2mX9aRb&u=a.fauvel%40fondation-aubrelle.org`;
const FORM_ACTION = `${BASE}/auth.php`;
const U = "a.fauvel@fondation-aubrelle.org";

export const key: PhishKey = {
  id: "shared-file-viewer",
  verdict: "malicious",
  summary:
    "Browser-in-the-browser credential phishing hosted on a partner's own website and sent from the partner's own mailbox. Nothing on the surface is new or foreign: the mail came from Marco Brunner's real Exchange Online mailbox at alpstein-vv.ch (SPF, DKIM and DMARC pass, the same mailbox server as his genuine November report), " +
    "and the link points to www.alpstein-vv.ch, registered in 2009, with a valid certificate and a clean reputation apart from one engine that saw one URL under /portal/dokumente/ today. The address looks like a client portal on the partner's own site, and on the surface that is plausible. It is not one: the site was broken into and a kit was placed in a folder the asset manager never had (its own contact page and our CRM record: reports come as PDF attachments, sign-offs by reply). " +
    "What decides it is in the page source and the proxy. 'Continue with Aubrelle SSO' opens no window: it un-hides div#sso-window, drawn with a title bar, a padlock and the address of our real sign-in. The form inside posts to auth.php on the partner's site, not to login.fondation-aubrelle.org, and it asks for a password, which our sign-in policy has not accepted since May 2025 (FIDO2 keys only). " +
    "The proxy joins the two: at 10:24:12 a.fauvel's browser sent a 71-byte POST to that same auth.php and was sent on to the partner's homepage (her 'it went to their homepage'). Her password left the browser. It cannot sign in to our Okta, but the directory still accepts it for staff Wi-Fi and the HR portal. " +
    "And it was used. At 10:29:47, five minutes after the POST, the HR portal accepted her directory password from 203.0.113.181, a residential proxy exit in Paris, with a Chrome browser she does not use; in that session (hrp-9b27e6c4a1) her salary account was changed at 10:31:20 to an account at Kuvanta Pay UAB in Vilnius, effective for the December payroll. She was at her desk in Lyon the whole time (her proxy rows from WKS-AU-012). " +
    "So: reset her password, end the HR portal session and the portal's other sessions for her, block the proxy exit, and have Payroll restore her bank account before the cut-off on 10 December at 12:00 and confirm the change with her in person. " +
    "Nobody else is exposed: s.garnier's copy was held by the strict anti-spam policy and never reached her, no other proxy row reaches the site, and l.perrin's HR portal session that morning came from the office with her own browser. Block the kit's URLs, purge her copy and tell the partner both the mailbox and the website are compromised. A temporary block of that one sender address until the partner confirms the mailbox is clean is reasonable but optional; never the whole alpstein-vv.ch domain, which still sends genuine work.",
  indicators: [
    {
      spots: ["s9", "s10"], type: "fake_browser_ui", weight: "required", decides: true,
      explain: "The 'window' is part of the page. A real pop-up is a separate browser window you can drag outside the page and whose address bar you can click and edit; this one is an element of the partner's web page that only looks like a window.",
      proof: "Page source: div#sso-window with a drawn title bar (win-titlebar), a drawn padlock and the address as text in span.win-url, hidden until the button is pressed; URLs tool: after the button press no request goes to login.fondation-aubrelle.org.",
    },
    {
      spots: ["s12", "e6"], type: "form_offsite", accept: ["credentials_submitted"], weight: "required", decides: true,
      explain: "The window shows login.fondation-aubrelle.org, but the form sends the username and password to auth.php in the kit's folder on the partner's site. Our own sign-in never posts anywhere but our identity provider.",
      proof: "Page source: <form method=\"post\" action=\"https://www.alpstein-vv.ch/portal/dokumente/auth.php\">; the URLs tool lists the same form target for the button's page.",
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
      explain: "www.alpstein-vv.ch is the partner's real website: registered in 2009, a valid certificate, a clean reputation. The page sits in /portal/dokumente/, a folder that looks like a client portal, but the partner has none: no link to it on the site, reports by PDF attachment in our CRM record. Someone with access to the site's hosting placed the kit there. Neither the old domain nor the path is the tell; the page source (a drawn window, a form posting to the same folder) is.",
    },
    {
      spots: ["s4", "e22"], type: "compromised_sender", accept: ["unusual_request"], weight: "bonus",
      explain: "Marco Brunner is a real contact at the partner, and the mail came from his real mailbox (the same Exchange Online mailbox server as his genuine report, with SPF, DKIM and DMARC passing). His mailbox was in someone else's hands: the partner's own IT called the service desk at 11:02 to say a third party signed in to it this morning and sent mail in his name until 10:50. Tell his firm the website is compromised too, which their call does not mention.",
      proof: "Records: service desk call log 11:02, Alpstein IT on the number in the CRM record: m.brunner's mailbox used by a third party 09:05 to 10:50, locked 10:51; mail search e12: the lure from his mailbox at 10:14.",
    },
    {
      spots: ["s13"], type: "prefilled_victim", weight: "bonus",
      explain: "The username is already filled in from the u= parameter of the link: the page was built for a.fauvel, which also tells you whoever sent it knew who would receive it.",
    },
    {
      spots: ["e18"], type: "account_misused", accept: ["odd_timing"], weight: "required", followUp: true,
      explain: "Follow-up: the password she typed at 10:24 was used five minutes later. The HR portal still signs staff in with the directory password, and at 10:29:47 it accepted a.fauvel's from 203.0.113.181, a residential proxy exit in Paris, with Chrome 159 on a Mac. Her own sessions that day come from the Lyon office (192.0.2.59) with Edge 159, and her workstation WKS-AU-012 was still on the proxy in Lyon. Same user, a new IP and browser, right after the POST: someone else holds her password.",
      proof: "Sign-ins: 2026-12-08 10:29:47, a.fauvel@fondation-aubrelle.org, HR portal, directory password, 203.0.113.181, AS64715 (Fibrelune SAS), Paris, session hrp-9b27e6c4a1; Proxy: POST auth.php 10:24:12 from WKS-AU-012; IP lookup: 203.0.113.181 France, residential proxy exit; Records: the 'All staff' policy keeps the password for the HR portal.",
    },
    {
      spots: ["e20"], type: "account_misused", accept: ["payment_request"], weight: "required", followUp: true,
      explain: "Follow-up: what the password was for. In the same HR portal session (hrp-9b27e6c4a1, same IP 203.0.113.181), ninety seconds after the sign-in, her salary account was moved from her French account to an account at a Lithuanian e-money institution, effective for the December payroll. Payroll diversion: her salary goes to the attacker unless the change is reversed before the cut-off.",
      proof: "Records: HR portal audit log, 2026-12-08 10:31:20, user a.fauvel, session hrp-9b27e6c4a1, source IP 203.0.113.181, salary bank account FR...189 to LT...2207 (Kuvanta Pay UAB, Vilnius), applies from the December payroll (cut-off 2026-12-10 12:00).",
    },
    {
      spots: ["e2"], type: "user_clicked", weight: "bonus",
      explain: "Her browser opened the partner's page from Outlook at 10:22:01. Opening alone gives nothing away; her POST at 10:24:12 does.",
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
      spots: ["e17", "e21"], reason: "usual_pattern", accept: ["approved_change"],
      explain: "l.perrin's HR portal session at 09:12 from the office address with Edge, and the emergency-contact change she made in it at 09:14. A colleague's normal use of the same portal on the same morning: not in scope.",
    },
    {
      spots: ["e8", "e11", "e19"], reason: "usual_pattern",
      explain: "a.fauvel's own sign-ins: Okta at 08:02 with her FIDO2 key from the Lyon office address, her Microsoft 365 SSO at 09:47 in the same session, and her HR portal visit on 3 December from the office with Edge. That is her baseline. Okta shows no sign-in for her from anywhere else after the POST: the key protects Okta, and the password went where the directory still accepts it, the HR portal.",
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
      { action: "revoke_downstream", targets: [U], wrongTargets: ["l.perrin@fondation-aubrelle.org"] },
      { action: "block_ip", targets: ["203.0.113.181"], wrongTargets: ["192.0.2.59"] },
      "hold_payment",
      "fix_auth_gap",
      "check_clicks",
      "purge_mailboxes",
      "notify_partner",
      { action: "block_sender", targets: ["m.brunner@alpstein-vv.ch"], wrongTargets: ["alpstein-vv.ch"], optional: true },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "isolate_host"],
  },
  scope: {
    recipients: [U],
    accounts: [U],
    hosts: [],
  },
  keyTerms: ["LDAP bind", "FIDO2 / WebAuthn"],
  skills: [
    "Browser-in-the-browser windows in the page source",
    "Compromised legitimate websites as phishing hosts (old domain, valid certificate, clean reputation)",
    "Joining the page's form target with the user's proxy POST",
    "Compromised partner mailboxes: authentication passes, the process changes",
    "Matching a sign-in page against the organisation's real sign-in method",
    "Following a stolen password to the systems that still accept it (HR portal, payroll diversion)",
  ],
  reference:
    "Browser-in-the-browser technique published by mr.d0x ('Browser In The Browser (BITB) Attack', March 2022) and seen in the wild in Ghostwriter campaigns reported by Google TAG (2022); phishing kits uploaded to compromised WordPress sites, which keep the site's age, certificate and reputation (APWG Phishing Activity Trends reports on compromised domains; Sucuri and Wordfence annual website threat reports); " +
    "delivery from a compromised partner mailbox as in Microsoft Threat Intelligence reporting on multi-stage AiTM and BEC chains (2023); payroll diversion through HR self-service portals after credential theft (FBI IC3 PSA I-091818-PSA 'Cybercriminals Utilize Social Engineering Techniques to Obtain Employee Credentials to Conduct Payroll Diversion', 2018; Microsoft Threat Intelligence 'Storm-2657' payroll-diversion reporting, October 2025). Organisations and people are fictional.",
};
