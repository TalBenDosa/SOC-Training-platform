import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "authenticator-reregistration",
  verdict: "malicious",
  summary:
    "QR-code phishing (quishing) aimed at hospital staff. The only call to action is a QR code, so the mail gateway has no link to scan and the victim moves to a phone, outside the hospital proxy. " +
    "The mail reads like an ICT notice and the sender domain azmeerhoven-it.com looks like a name the hospital could use, but it was registered on 2026-12-04 and passes SPF, DKIM and DMARC for itself, which proves only that the attacker set up their own domain properly. " +
    "The QR payload opens an adversary-in-the-middle copy of the AZ Meerhoven AD FS sign-in that relays the password and the MFA approval and keeps the session cookie. " +
    "Two accounts already signed in through the proxy address: those sessions are the attacker's. Within two minutes of each relayed sign-in, the same account registered a new authenticator app from the same proxy address, once from another browser (an iPhone with Safari, right after an Android phone signed in): that is the stolen session being used from the attacker's own browser. AD FS and Entra ID each log their own id (ActivityId, correlationId), so the rows join on user, address and minute, not on an id.",
  indicators: [
    {
      // Wave P (Tal 2026-12-14): the visible cues are weak signals. The QR, the sender name and the deadline are all
      // things a real ICT notice can carry; the domain lookup, the relayed page and the knowledge base decide.
      spots: ["s10"], type: "qr_code", weight: "bonus",
      explain: "A QR code instead of a link hides the destination from the mail filter and from the reader and moves the victim onto a phone with no proxy and no EDR. Genuine authenticator registration also uses a QR code, but on the security info page after signing in, never one printed in a mail, so decode it before judging.",
      proof: "QR tool: payload https://login.azmeerhoven-it.com/mfa/register?id=bGRlY2xlcmNx",
    },
    {
      spots: ["s1", "s10", "e1", "e10", "e11", "e2"], type: "lookalike_domain", weight: "bonus",
      explain: "AZ Meerhoven mail comes from @azmeerhoven.be; azmeerhoven-it.com adds '-it' to the real name. A hospital could use a separate domain for an IT service, so the name alone is a reason to look it up, not the proof. SPF, DKIM and DMARC all pass and align, but they align to azmeerhoven-it.com: the authentication is perfect for a domain the hospital does not own.",
    },
    {
      spots: ["s11"], type: "threat_consequence", weight: "bonus",
      explain: "A lock-out deadline two days away turns a request into a threat. Real ICT notices set deadlines too, which is why it is only a weak signal.",
    },
    {
      spots: ["s1", "s10", "e1", "e10", "e11", "e2", "w1"], type: "new_domain", weight: "required", decides: true,
      explain: "The domain behind both the sender and the QR code, azmeerhoven-it.com, is four days old, registered with the owner hidden, while the hospital's own domain azmeerhoven.be was registered in 2003. ICT's knowledge base says ICT mails only from azmeerhoven.be and registers authenticators on the security info page after sign-in. ICT does not set up a new domain for an audit.",
      proof: "WHOIS azmeerhoven-it.com registered 2026-12-04; certificate notBefore and CT first seen 2026-12-04. Records: ICT knowledge base KB-0412, mail from ICT only from azmeerhoven.be.",
    },
    {
      spots: ["s4", "h2"], type: "external_origin", weight: "bonus",
      explain: "A message from our own ICT office arrives from inside the tenant; this one is anonymous internet mail with our external banner.",
      proof: "Headers: AuthAs Anonymous, first hop mail.azmeerhoven-it.com (203.0.113.60).",
    },
    {
      spots: ["e5", "e7"], type: "account_misused", weight: "bonus",
      explain: "The proof that the page worked: right after each relayed sign-in, a new authenticator app was registered on the same session from the page's own address. The attacker now has a second factor of their own on n.peeters and s.wouters; resetting the password alone does not remove it.",
      proof: "Sign-in log: 'User registered security info' at 07:54 (n.peeters) and 08:11 (s.wouters) from 203.0.113.62, one and two minutes after their AD FS token rows from the same address.",
    },
    {
      spots: ["e12"], type: "unusual_request", weight: "bonus",
      explain: "Real MFA registration at AZ Meerhoven is done on the security info page after signing in, never by scanning a code from an email, and ICT mails only from azmeerhoven.be (knowledge base KB-0412).",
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
    { spot: "s8", explain: "The greeting uses her name, built from her address (l.declercq). Mail-merge tools do that for every recipient; a named greeting proves nothing either way." },
    { spot: "s12", explain: "Asking for the phone and the authenticator app is what any registration notice says. It is not a finding on its own; where the QR code leads is." },
    { spot: "e3", explain: "The reporter's own sign-in this morning, from the hospital's egress address on her workstation. She did not scan the code; her account is not in scope." },
    { spot: "h1", explain: "Return-Path is on azmeerhoven-it.com, the same domain as From, so SPF is aligned and DMARC passes. It passes for the attacker's own domain: pass tells you who sent it, not that it is safe." },
    { spot: "h4", explain: "The DKIM signature is valid: the key at mail._domainkey.azmeerhoven-it.com verifies it. It was made with the attacker's key for their own domain." },
    { spot: "h3", explain: "203.0.113.60 is exactly what the attacker's SPF record lists. A sending IP that matches SPF is expected when the attacker owns the domain." },
    { spot: "s9", explain: "The NIS2 audit is real: Belgian hospitals are in scope and staff have heard about it. Attackers borrow real context to sound credible." },
    { spot: "s16", explain: "ext. 3300 is the real ICT Service Desk number, copied to look genuine." },
  ],
  clears: [
    { spots: ["h5", "h4"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for azmeerhoven-it.com: the message really left the mail system of azmeerhoven-it.com, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
  ],
  auth: {
    sendingIp: "203.0.113.60",
    envelopeDomain: "azmeerhoven-it.com",
    fromDomain: "azmeerhoven-it.com",
    dkimDomain: "azmeerhoven-it.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: the hop where Microsoft took the mail is 'Received: from mail.azmeerhoven-it.com (203.0.113.60)'; 203.0.113.61 below it is the client that submitted to that server. " +
      "SPF: Return-Path security@azmeerhoven-it.com, TXT azmeerhoven-it.com is 'v=spf1 ip4:203.0.113.60 -all': authorised, and the same domain as From (aligned). " +
      "DKIM: DKIM-Signature d=azmeerhoven-it.com s=mail; the key is published at mail._domainkey.azmeerhoven-it.com and the signature verifies; d= equals the From domain (aligned). " +
      "DMARC (RFC 9989): _dmarc.azmeerhoven-it.com says p=none, and both SPF and DKIM pass aligned, so DMARC passes. " +
      "All of it is true and all of it is about a four-day-old domain that is not ours: azmeerhoven.be publishes p=reject and was never involved.",
  },
  actions: {
    required: ["purge_mailboxes", "block_url", "block_sender", "reset_credentials", "review_mfa_methods", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam"],
  },
  // R7 playtest: the light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: ["n.peeters@azmeerhoven.be", "s.wouters@azmeerhoven.be"], hosts: [] },
  skills: ["QR codes in email (quishing)", "Look-alike domains that pass SPF, DKIM and DMARC", "WHOIS and certificate age", "Scoping when the click happens on a phone"],
  reference:
    "QR-code MFA re-registration lures (APWG Phishing Activity Trends Report Q1 2025 on QR-code waves; FTC consumer alert on QR codes, Dec 2023) landing on adversary-in-the-middle kits such as Tycoon 2FA (Sekoia 2024).",
};
