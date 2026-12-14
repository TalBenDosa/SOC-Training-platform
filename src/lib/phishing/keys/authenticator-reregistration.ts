import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "authenticator-reregistration",
  verdict: "malicious",
  summary:
    "QR-code phishing (quishing) dressed as the hospital's own two-step sign-in service. AZ Meerhoven really uses Loqvane behind its AD FS, and Loqvane's real activation mails come from outside, with the [EXTERNAL] banner, so neither the sender name, the banner nor the QR code decides anything here. " +
    "The tools do. The sender domain loqvane-enroll.com was registered on 2026-12-04 behind a privacy service; Loqvane's own domain loqvane.io belongs to Loqvane B.V. since 2015, and its activation mails (j.claes got one on 26 November) come from no-reply@notify.loqvane.io. ICT's knowledge base says activation happens only after a Service Desk reset and the code is scanned inside the Loqvane app, never on a web page. The mail passes SPF, DKIM and DMARC for loqvane-enroll.com, which proves only that the attacker set up his own domain properly. " +
    "The QR payload opens an adversary-in-the-middle copy of the AZ Meerhoven AD FS sign-in on login.azmeerhoven-it.com (registered the same day) that relays the password and the Loqvane push and keeps the session cookie. " +
    "Two accounts already signed in through the proxy address: those sessions are the attacker's. Within two minutes of each relayed sign-in, a new Loqvane device was activated on the same account from the same proxy address, from an iPhone browser: the stolen session used to add the attacker's own second factor. AD FS and Loqvane each log their own id, so the rows join on user, address and minute, not on an id.",
  indicators: [
    {
      // Wave P (Tal 2026-12-14): the visible cues are weak signals. The QR, the sender name and the deadline are all
      // things a real ICT notice can carry; the domain lookup, the relayed page and the knowledge base decide.
      spots: ["s10"], type: "qr_code", weight: "bonus",
      explain: "A QR code instead of a link hides the destination from the mail filter and from the reader and moves the victim onto a phone with no proxy and no EDR. Genuine Loqvane activation mails carry a QR code too, so the code itself decides nothing: decode it. Loqvane's code holds a loqvane:// activation link for the app; this one holds a web address.",
      proof: "QR tool: payload https://login.azmeerhoven-it.com/mfa/register?id=bGRlY2xlcmNx",
    },
    {
      spots: ["s1", "s10", "e1", "e10", "e11", "e2", "w3", "w1", "h3"], type: "lookalike_domain", weight: "bonus",
      explain: "Loqvane's activation mails come from notify.loqvane.io; loqvane-enroll.com adds a word to the vendor's name, and the QR code points to azmeerhoven-it.com, which adds '-it' to the hospital's. Vendors do run extra domains, so a name alone is a reason to look it up, not the proof. SPF, DKIM and DMARC all pass and align, but they align to loqvane-enroll.com: the authentication is perfect for a domain neither Loqvane nor the hospital owns.",
    },
    {
      spots: ["s11"], type: "threat_consequence", weight: "bonus",
      explain: "A lock-out deadline two days away turns a request into a threat. Real ICT notices set deadlines too, which is why it is only a weak signal.",
    },
    {
      spots: ["s1", "s10", "e1", "e10", "e11", "e2", "w1", "w3", "e12", "h3"], type: "new_domain", weight: "required", decides: true,
      explain: "Both domains behind this mail are four days old with the owner hidden: loqvane-enroll.com sent it and azmeerhoven-it.com hosts the QR code's page, both registered on 2026-12-04 at the same registrar on the same name servers. Loqvane's own domain loqvane.io belongs to Loqvane B.V. since 2015, its real activation mail to j.claes on 26 November came from no-reply@notify.loqvane.io, and ICT's knowledge base names that sender and says the code is scanned in the app after a Service Desk reset.",
      proof: "WHOIS loqvane-enroll.com and azmeerhoven-it.com registered 2026-12-04, PDR Ltd., REDACTED FOR PRIVACY, ns1/ns2.hostvex-dns.net; loqvane.io registered 2015-02-10 to Loqvane B.V. Mail search: 26 Nov 'Activate Loqvane on your new phone' from no-reply@notify.loqvane.io. Records: ICT knowledge base KB-0412.",
    },
    {
      spots: ["h3", "h2"], type: "sending_software", accept: ["external_origin"], weight: "bonus",
      explain: "Loqvane's real mail leaves its own network (AS64639, notify.loqvane.io, DMARC p=reject). This one came from a Postfix server on a rented address, mail.loqvane-enroll.com (203.0.113.60), that is not in loqvane.io's SPF range.",
      proof: "Headers: first hop mail.loqvane-enroll.com (203.0.113.60), Postfix; DNS: loqvane.io SPF ip4:192.0.2.160/28.",
    },
    {
      spots: ["e5", "e7"], type: "account_misused", weight: "bonus",
      explain: "The proof that the page worked: right after each relayed sign-in, a new Loqvane device was activated on the same account from the page's own address. The attacker now has a second factor of his own on n.peeters and s.wouters; resetting the password alone does not remove it.",
      proof: "Sign-in log, Loqvane device log: 'Device activated: iPhone' at 07:54 (n.peeters) and 08:11 (s.wouters) from 203.0.113.62, one and two minutes after their AD FS token rows from the same address.",
    },
    {
      spots: ["e12"], type: "unusual_request", weight: "bonus",
      explain: "Real Loqvane activation at AZ Meerhoven follows a Service Desk reset for a new or lost phone, and the code is scanned inside the Loqvane app; an all-staff change is announced on the intranet and by the ward managers first (knowledge base KB-0412). Nobody reset these accounts.",
      proof: "Records: ICT knowledge base KB-0412.",
    },
    {
      spots: ["s10", "e4", "e6"], type: "aitm_proxy", accept: ["account_misused"], weight: "required", decides: true,
      explain: "The landing page is the real AD FS page relayed through the attacker's host, so MFA alone does not stop the theft of the session.",
      proof: "URL tool: AD FS response headers and HTML that still references sts.azmeerhoven.be, served by login.azmeerhoven-it.com; the sign-in log shows two AZ Meerhoven sign-ins from 203.0.113.62, the page's own host.",
    },
    {
      spots: ["s2", "s11"], type: "urgency", weight: "bonus",
      explain: "'Action required' and a deadline in the subject.",
    },
    {
      spots: ["e1", "e10", "e11", "e2", "t1"], type: "mass_recipients", accept: ["bulk_marketing"], weight: "bonus",
      explain: "The same message went to 212 mailboxes within minutes. The mail search shows it reaching nursing staff and a ward mailbox alike: a notice about one person's own account does not go to a whole organisation at once.",
      proof: "Message trace: 212 recipients, 212 delivered; Mail search delivery rows minutes apart.",
    },
  ],
  decoys: [
    { spot: "s4", explain: "The [EXTERNAL] banner is on every Loqvane mail, the genuine ones included, because Loqvane mails from outside the hospital (KB-0412). It says where the mail came from, not who sent it." },
    { spot: "s14", explain: "'Sent by Loqvane on behalf of AZ Meerhoven' is the footer Loqvane's real mails carry. A copy keeps it; the sender domain and the QR payload are what differ." },
    { spot: "e13", explain: "A genuine Loqvane activation mail from no-reply@notify.loqvane.io to j.claes on 26 November, after the Service Desk reset his phone. It is the yardstick, not a finding." },
    { spot: "s8", explain: "The greeting uses her name, built from her address (l.declercq). Mail-merge tools do that for every recipient; a named greeting proves nothing either way." },
    { spot: "s12", explain: "Asking for the phone and the authenticator app is what any registration notice says. It is not a finding on its own; where the QR code leads is." },
    { spot: "e3", explain: "The reporter's own sign-in this morning, from the hospital's egress address on her workstation. She did not scan the code; her account is not in scope." },
    { spot: "h1", explain: "Return-Path is on loqvane-enroll.com, the same domain as From, so SPF is aligned and DMARC passes. It passes for the attacker's own domain: pass tells you who sent it, not that it is safe." },
    { spot: "h4", explain: "The DKIM signature is valid: the key at mail._domainkey.loqvane-enroll.com verifies it. It was made with the attacker's key for their own domain." },
    { spot: "s9", explain: "The NIS2 audit is real: Belgian hospitals are in scope and staff have heard about it. Attackers borrow real context to sound credible." },
    { spot: "s16", explain: "ext. 3300 is the real ICT Service Desk number. Pointing to the organisation's own desk is what Loqvane's real mails do too." },
  ],
  clears: [
    { spots: ["h5", "h4"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for loqvane-enroll.com: the message really left the mail system of loqvane-enroll.com, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
  ],
  auth: {
    sendingIp: "203.0.113.60",
    envelopeDomain: "loqvane-enroll.com",
    fromDomain: "loqvane-enroll.com",
    dkimDomain: "loqvane-enroll.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: the hop where Microsoft took the mail is 'Received: from mail.loqvane-enroll.com (203.0.113.60)'; 203.0.113.61 below it is the client that submitted to that server. " +
      "SPF: Return-Path no-reply@loqvane-enroll.com, TXT loqvane-enroll.com is 'v=spf1 ip4:203.0.113.60 -all': authorised, and the same domain as From (aligned). " +
      "DKIM: DKIM-Signature d=loqvane-enroll.com s=mail; the key is published at mail._domainkey.loqvane-enroll.com and the signature verifies; d= equals the From domain (aligned). " +
      "DMARC (RFC 9989): _dmarc.loqvane-enroll.com says p=none, and both SPF and DKIM pass aligned, so DMARC passes. " +
      "All of it is true and all of it is about a four-day-old domain that is neither Loqvane's nor ours: loqvane.io publishes p=reject and was never involved.",
  },
  actions: {
    required: ["purge_mailboxes", "block_url", "block_sender", "reset_credentials", "review_mfa_methods", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "genuine_go_ahead"],
  },
  // R7 playtest: the light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: ["n.peeters@azmeerhoven.be", "s.wouters@azmeerhoven.be"], hosts: [] },
  skills: ["QR codes in email (quishing)", "When the real sender is external too: comparing with the vendor's genuine mail", "Domains that pass SPF, DKIM and DMARC for themselves", "WHOIS and certificate age", "Scoping when the click happens on a phone"],
  reference:
    "Lures that copy the organisation's identity or MFA provider on domains built from the victim's or the vendor's name, such as victimname-sso or victimname-okta (CISA and FBI advisory AA23-320A on Scattered Spider, November 2023; Group-IB '0ktapus' report, August 2022); QR-code MFA re-registration lures (APWG Phishing Activity Trends Report Q1 2025 on QR-code waves; FTC consumer alert on QR codes, Dec 2023) landing on adversary-in-the-middle kits such as Tycoon 2FA (Sekoia 2024).",
};
