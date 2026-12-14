import type { PhishKey } from "../types";

/** Every spot that shows inkpathdocs.com (its WHOIS and the proxy rows to its hosts). */
const KIT_DOMAIN = ["w3", "e10", "e11", "e12", "e13", "e14", "e15", "e16", "e17", "e18", "e22", "e23"];

export const key: PhishKey = {
  id: "supply-agreement-envelope",
  verdict: "malicious",
  summary:
    "Adversary-in-the-middle session theft behind a genuine e-signature envelope, found because the stolen session tripped an identity alert, not because anyone reported it. " +
    "Someone opened an Inkpath account under the name of Dunvarra Packaging, a real supplier of ours, and sent a one-page 'Supply Agreement 2027' to four Lettermoy addresses. Inkpath delivered it from its own platform, so SPF, DKIM and DMARC pass and align for inkpath.net and the mail looks exactly like every Inkpath envelope. " +
    "The only thing the account owner controls is the content: the page in the envelope says the full agreement is in a 'secure document portal' and links to view.inkpathdocs.com, registered on 2026-12-06. " +
    "At 08:22 n.tiernan's browser followed it to login.inkpathdocs.com, which relayed our real Entra sign-in: the proxy shows her username, password and the Authenticator approval going to that host (GetCredentialType, /common/login, SAS/BeginAuth, EndAuth, ProcessAuth, kmsi), never to the identity provider itself, and then a PDF so she saw a document and noticed nothing. " +
    "Entra logged her sign-in at 08:23:00 from 198.51.100.124, the A record of login.inkpathdocs.com, with her own Edge user agent and a new session 0ab69198-94a1-4084-b66e-5ed497a117d0. " +
    "Seventeen minutes later that same session was used from 192.0.2.37 (a London VPS) with a Linux Chrome 159 browser and no MFA prompt (claim in the token): that replay is what ID Protection rated as unfamiliar sign-in properties. " +
    "In the replayed session (audit AADSessionId 0ab69198-...) an inbox rule '..' was created at 08:41:37 that moves anything mentioning Dunvarra, Inkpath, invoices, bank details or remittances to RSS Subscriptions and marks it read; at 08:52 the real Dunvarra price-review reply was already moved there. That is the set-up for invoice or bank-detail fraud from her mailbox. " +
    "The Purview audit for her mailbox shows what the replayed session did with it: from 192.0.2.37, in Outlook on the web and in the stolen session, it opened the envelope and the Dunvarra price-review mail in the Inbox at 08:40, her own sent replies to Dunvarra at 08:43, and at 08:58 the Dunvarra reply that the rule had just hidden in RSS Subscriptions. The same search returns one Send for the morning, at 08:33 from her own Outlook in the office, and none from the replayed session: so far the attacker reads the supplier thread and keeps the answers from her, the step before writing to the supplier or to finance as her. " +
    "c.dunleavy opened the same envelope and loaded the relayed sign-in page at 08:57 but sent nothing, and no relayed sign-in exists for him; r.ruane has not opened it; the copy for m.gilsenan was not delivered. " +
    "Contain n.tiernan (reset, revoke sessions, remove the rule), block the kit domain and both attacker IPs, purge the remaining copies and have Inkpath close the account.",
  indicators: [
    {
      spots: ["e10"], type: "user_clicked", weight: "bonus",
      explain: "n.tiernan opened the document link at 08:22:09 from the Inkpath page, the first step of everything that followed.",
      proof: "Proxy: 2026-12-08 08:22:09, n.tiernan, LM-NB-0412, GET view.inkpathdocs.com, 302.",
    },
    {
      spots: ["e29", "e12", "e14", "e15", "e16", "e17"], type: "aitm_proxy", weight: "required", decides: true, accept: ["account_misused"],
      explain:
        "Her browser never spoke to the identity provider during this sign-in: every step of the Entra sign-in conversation (username check, password, the Authenticator push and its polling, the keep-me-signed-in page) went to login.inkpathdocs.com, " +
        "and Entra recorded the sign-in as coming from 198.51.100.124, the address that host resolves to, carrying her own Edge user agent because the page relayed her browser's headers. A server in the middle completed MFA for her and kept the session cookie, so MFA was satisfied and still did not protect her. " +
        "The join is three values: the time (her ProcessAuth POST at 08:22:59, the Entra sign-in at 08:23:00), the IP (the Entra client IP is the DNS A record of the host her browser posted to) and the user agent.",
      proof:
        "Proxy: n.tiernan on LM-NB-0412, 08:22:27 to 08:23:02, POST login.inkpathdocs.com /common/GetCredentialType, /common/login, /common/SAS/BeginAuth, /common/SAS/EndAuth, /common/SAS/ProcessAuth, /kmsi. " +
        "Sign-ins: 08:23:00 n.tiernan OfficeHome interactive, MFA completed, client IP 198.51.100.124 (AS64701 Veldwerk Hosting, Amsterdam), Edge user agent, device not registered, session 0ab69198-94a1-4084-b66e-5ed497a117d0. DNS query: login.inkpathdocs.com A 198.51.100.124.",
    },
    {
      spots: ["e13"], type: "credentials_submitted", weight: "required", accept: ["form_offsite", "credential_request"],
      explain:
        "The POST to /common/login on the relay host carries her password (2,317 bytes, the size of the Entra password form with its context fields). This is her own submission, not yet the attacker's use of it: it tells you the password is known and must be reset, not only the session revoked.",
      proof: "Proxy: 08:22:41 n.tiernan POST https://login.inkpathdocs.com/common/login, request 2317 bytes, response 200.",
    },
    {
      spots: KIT_DOMAIN, type: "new_domain", weight: "required",
      explain:
        "inkpathdocs.com was registered on 2026-12-06, its Let's Encrypt certificate for inkpathdocs.com, login. and view. was issued the same evening and first seen in CT that day, and the web gateway already files it as a newly registered domain. " +
        "Inkpath itself has used inkpath.net since 2010. A two-day-old domain is not proof by itself, but it is where her sign-in went.",
      proof: "WHOIS / RDAP inkpathdocs.com: created 2026-12-06, NameSilo, privacy-redacted; certificate notBefore 2026-12-06T21:47:13Z, CT first seen 2026-12-06; Proxy: category 'Newly Registered Domain' on every row to view. and login.inkpathdocs.com.",
    },
    {
      spots: ["e31", "e32", "e33", "e36"], type: "account_misused", weight: "required", followUp: true, accept: ["odd_timing"],
      explain:
        "The session created by the relayed sign-in is replayed from another place: same session id 0ab69198-94a1-4084-b66e-5ed497a117d0, but client IP 192.0.2.37 (a London VPS leased on 2026-12-04), a Linux Chrome 159 user agent she does not use, no registered device, and no MFA prompt because the stolen cookie already holds the MFA claim. " +
        "It opens her mailbox in Outlook on the web at 08:40 and is still refreshing at 08:58, while her own laptop keeps working from the office on its own session. This replay, not her click, is what ID Protection rated: the alert's correlation ID is the 08:40:12 row.",
      proof:
        "Sign-ins: 08:40:12 One Outlook Web interactive, 'MFA requirement satisfied by claim in the token', 192.0.2.37 (AS64702 Pellbrook Cloud, London), Linux Chrome 159, session 0ab69198-94a1-4084-b66e-5ed497a117d0, correlation eda49e16-a8a0-4ba8-baa5-c31b00f63c2c; non-interactive at 08:40:15 and 08:58:47 from the same IP and session. " +
        "Records: ID Protection risk detection, unfamiliarFeatures, medium, same correlation ID. Compare the relay sign-in at 08:23:00 (same session id, 198.51.100.124, her Edge).",
    },
    {
      spots: ["e37", "e6"], type: "account_misused", weight: "required", followUp: true,
      explain:
        "An inbox rule she did not make: created at 08:41:37, ninety seconds after the replay, from 192.0.2.37 in Outlook on the web, in the session whose AADSessionId is the stolen 0ab69198 session. The name '..' is meant to be overlooked; the words (Dunvarra, Inkpath, invoice, bank details, remittance) pick the supplier the lure used and the mail a payment fraud would need to hide; " +
        "moving to RSS Subscriptions and marking read keeps the real supplier's answers out of her sight. It already worked: the genuine Dunvarra reply of 08:52 went straight to that folder, read. Her own rule of March came from the office IP in her own session, with an ordinary name and a folder she uses.",
      proof:
        "Audit (Purview, Exchange admin record New-InboxRule): 2026-12-08T08:41:37, UserId n.tiernan, ClientIP 192.0.2.37, AppPoolName MSExchangeOWAAppPool, ClientAppId 9199bf20-... (One Outlook Web), AppAccessContext.AADSessionId 0ab69198-94a1-4084-b66e-5ed497a117d0, parameters -SubjectOrBodyContainsWords Dunvarra, Inkpath, invoice, bank details, remittance -MoveToFolder RSS Subscriptions -MarkAsRead. " +
        "Mail search: 08:52:06 orders@dunvarra-packaging.ie to n.tiernan 'RE: Price review 2027: revised schedule', delivered to the RSS Subscriptions folder, not the Inbox.",
    },
    {
      spots: ["e44", "e45", "e46"], type: "account_misused", accept: ["data_accessed"], weight: "required", followUp: true,
      explain:
        "What the stolen session read. MailItemsAccessed records with MailAccessType Bind are single messages opened, listed by InternetMessageId; these three carry the replay's address 192.0.2.37, the One Outlook Web client id and, in AppAccessContext, the stolen session 0ab69198. " +
        "At 08:40:41, seconds after the replay signed in, it opened the envelope and the Dunvarra price-review mail; at 08:43:58 her two sent replies in that thread (how she writes to the supplier); at 08:58:53, right after the 08:58:47 token refresh, the Dunvarra reply of 08:52 that the new rule had moved to RSS Subscriptions and marked read. " +
        "Her own records look different: Sync (folder-level, desktop Outlook), office address 192.0.2.26, her own session 1a65e751. The same search returns no Send from 192.0.2.37: no mail has gone out as her yet, which is why the reset and the rule removal now, and a call to Dunvarra, still come before any fraud mail.",
      proof:
        "Audit (Purview): 2026-12-08T08:40:41 MailItemsAccessed, MailAccessType Bind, ClientIPAddress 192.0.2.37, ClientInfoString Client=OWA;Action=ViaProxy, ClientAppId 9199bf20-a13f-4107-85dc-02114787ef48, AppAccessContext.AADSessionId 0ab69198-94a1-4084-b66e-5ed497a117d0, \\Inbox: <4jkBbG2FltzPTRk@mta-03.mail.inkpath.net>, <a3f1c9e2-5b7d-4e08-9c61-2d4e8f0b7a13@dunvarra-packaging.ie>; 08:43:58 Bind \\Sent Items, OperationCount 2; " +
        "08:58:53 Bind \\RSS Subscriptions <6e02b8d4-91c5-4a7f-b3e0-58d1f2c94a6b@dunvarra-packaging.ie> (Mail search: the Dunvarra reply delivered 08:52:06 to RSS Subscriptions). Only Send in the window: 08:33:15 from 192.0.2.26, Client=MSExchangeRPC, 'Pallet forecast w/c 14 Dec'.",
    },
    {
      spots: KIT_DOMAIN, type: "lookalike_domain", weight: "bonus",
      explain: "inkpathdocs.com puts the e-signature service's name in front of a generic word so 'view.inkpathdocs.com' reads like part of Inkpath. Inkpath's own hosts all sit under inkpath.net.",
      proof: "Domain lookup: inkpathdocs.com registered 2026-12-06 by a privacy-redacted owner; inkpath.net registered 2010 by Inkpath Systems Ltd.",
    },
    {
      // Wave O (R9 playtest, tier3): the attacker's own account on the real e-signature platform.
      spots: ["s1", "s6"], type: "attacker_account", accept: ["compromised_sender", "trusted_host_abuse", "impersonates_contact"], weight: "bonus",
      explain:
        "The envelope is genuine Inkpath mail, sent by an Inkpath account in Dunvarra's name that the attacker opened: Dunvarra signs its contracts on paper and runs the December price review by email (vendor master), from orders@dunvarra-packaging.ie. The platform is real and its checks pass; the account is not Dunvarra's. Marking the sender line as an attacker-opened platform account, or as a real service used to carry the lure, are both right.",
      proof: "Records: ERP vendor master, Dunvarra Packaging Ltd: supply agreement 2025 to 2027 signed on paper (2024-11-29), price review each December by email, contact orders@dunvarra-packaging.ie. Headers: From 'Dunvarra Packaging via Inkpath' <sign@inkpath.net>, Reply-To a free webmail address; our stamp passes SPF, DKIM and DMARC for inkpath.net.",
    },
    {
      spots: ["h3"], type: "freemail_sender", weight: "bonus", accept: ["reply_to_mismatch"],
      explain:
        "Inkpath puts the account owner's own address in Reply-To. Here the 'Dunvarra Packaging' account belongs to a free Orbimail mailbox, while the supplier's real mail comes from dunvarra-packaging.ie. On its own this is weak (small firms do open accounts with free mail), but it says who controls the envelope.",
      proof: "Headers: Reply-To dunvarra.contracts@orbimail.io; Records: vendor master contact orders@dunvarra-packaging.ie.",
    },
    {
      spots: ["s8", "s10"], type: "unusual_request", weight: "bonus", accept: ["impersonates_contact"],
      explain:
        "Dunvarra's supply agreement already runs to the end of 2027 and was signed on paper; the yearly price review is done by email, and the real review thread was still going on 26 November and on the morning itself. A new '2027 agreement' through an e-signature service is outside how this supplier works.",
      proof: "Records: ERP vendor master, contract 2025 to 2027 signed on paper, price review each December by email; Mail search: 'Price review 2027: revised schedule' threads from orders@dunvarra-packaging.ie.",
    },
  ],
  decoys: [
    { spot: "e27", explain: "e.mcgrory signing in from a Milan hotel network on her own compliant laptop, with MFA completed in Authenticator. A foreign IP is not a problem in itself: the travel desk booked her into Milan from 6 to 9 December." },
    { spot: "e38", explain: "n.tiernan's own inbox rule from March: office IP 192.0.2.26, Outlook on the web in her own session, a named rule filing supplier statements into a Statements folder. An inbox rule is not suspicious by itself; how, from where and what it does are." },
    { spot: "s9", explain: "The Review document button goes to app.inkpath.net, Inkpath's real envelope page. The envelope is genuine Inkpath traffic; the link to the relay sits inside the document the account owner uploaded." },
    { spot: "s4", explain: "The external banner appears on every mail from outside Lettermoy Foods, including every genuine Inkpath envelope. It is not a finding." },
    { spot: "h4", explain: "Return-Path bounce-c4a81f3e@mail.inkpath.net differs from the From address sign@inkpath.net, which is how Inkpath tracks bounces per envelope. Its domain mail.inkpath.net shares the organisational domain inkpath.net, so SPF passes and aligns." },
  ],
  clears: [
    {
      spots: ["h1", "h2"], reason: "aligned_auth",
      explain:
        "Our Exchange Online stamp shows SPF, DKIM and DMARC passing for inkpath.net, and the signature verifies against the ip2026 key Inkpath publishes. The envelope really came from Inkpath. That proves the platform, not the person who opened the account on it.",
    },
    {
      spots: ["e25", "e28", "e34"], reason: "usual_pattern",
      explain:
        "n.tiernan's own sessions this morning: her compliant laptop LM-NB-0412, the office address 192.0.2.26, desktop Outlook and Teams, one session id from 07:48 to 09:02. They are the baseline that makes the 08:23 relay row and the 08:40 replay rows stand out, and they show the attacker's session runs alongside hers, not instead of it.",
    },
    {
      spots: ["e42", "e43", "e47"], reason: "usual_pattern",
      explain:
        "Her own mailbox access in the same audit search: desktop Outlook (Client=MSExchangeRPC) syncing the Inbox at 07:48 and 09:02 and sending one internal mail at 08:33, all from the office address 192.0.2.26 in her own session 1a65e751. Sync records name a folder, not messages, because desktop Outlook downloads the folder. This is the baseline the three Bind records from 192.0.2.37 stand out against.",
    },
    {
      spots: ["e41"], reason: "approved_change", accept: ["usual_pattern"],
      explain: "The travel desk booking (approved 17 November) puts e.mcgrory in Milan from 6 to 9 December, which explains her 08:02 sign-in from a Milan hotel network on her own compliant device.",
    },
  ],
  actions: {
    required: [
      "harden_sign_in",
      { action: "reset_credentials", targets: ["n.tiernan@lettermoy-foods.ie"], wrongTargets: ["r.ruane@lettermoy-foods.ie", "e.mcgrory@lettermoy-foods.ie"] },
      { action: "block_ip", targets: ["198.51.100.124", "192.0.2.37"], wrongTargets: ["192.0.2.26", "198.51.100.127", "198.51.100.179"] },
      { action: "block_url", targets: ["inkpathdocs.com"], wrongTargets: ["inkpath.net", "app.inkpath.net"] },
      { action: "contact_actor_user", targets: ["n.tiernan@lettermoy-foods.ie"] },
      { action: "remove_mailbox_rules", targets: ["n.tiernan@lettermoy-foods.ie"], wrongTargets: ["r.ruane@lettermoy-foods.ie", "e.mcgrory@lettermoy-foods.ie", "c.dunleavy@lettermoy-foods.ie"] },
      "purge_mailboxes",
      "check_clicks",
      "report_brand",
      { action: "revoke_downstream", targets: ["n.tiernan@lettermoy-foods.ie"], optional: true },
      { action: "review_mfa_methods", targets: ["n.tiernan@lettermoy-foods.ie"], optional: true },
      {
        action: "block_sender", targets: ["dunvarra.contracts@orbimail.io"], optional: true,
        wrongTargets: ["sign@inkpath.net", "inkpath.net", "orbimail.io", "dunvarra-packaging.ie", "orders@dunvarra-packaging.ie"],
      },
      { action: "warn_impersonated", optional: true },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["release_message", "mark_spam", "close_tune_detection", "isolate_host", "genuine_go_ahead"],
  },
  // R7 playtest (tier3): what comes first at expert.
  firstStep: {
    actions: ["reset_credentials"],
    explain: "The stolen session cookie is still valid and the hidden inbox rule keeps working while it is. Reset the password and revoke her sessions first, then remove the rule and warn the supplier's contacts.",
  },
  scope: {
    recipients: ["n.tiernan@lettermoy-foods.ie", "c.dunleavy@lettermoy-foods.ie", "r.ruane@lettermoy-foods.ie"],
    accounts: ["n.tiernan@lettermoy-foods.ie"],
    hosts: [],
  },
  auth: {
    sendingIp: "198.51.100.179",
    envelopeDomain: "mail.inkpath.net",
    fromDomain: "inkpath.net",
    dkimDomain: "inkpath.net",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: our MX hop 'DB1PEPF000509F4.mail.protection.outlook.com' received it from mta-03.mail.inkpath.net (198.51.100.179), which is also CIP in X-Forefront-Antispam-Report. Envelope: Return-Path bounce-c4a81f3e@mail.inkpath.net, so mail.inkpath.net. From: sign@inkpath.net. " +
      "SPF: mail.inkpath.net publishes v=spf1 ip4:198.51.100.176/29 -all, which covers .179, so SPF passes; mail.inkpath.net and inkpath.net share the organisational domain, so it aligns (relaxed). " +
      "DKIM: d=inkpath.net s=ip2026, key published at ip2026._domainkey.inkpath.net, the signature verifies and d= is the From domain, so it aligns. DMARC: p=reject at _dmarc.inkpath.net; both aligned passes give dmarc=pass. " +
      "Everything passes because Inkpath sent it; authentication cannot tell you who owns the Inkpath account.",
  },
  keyTerms: ["MailItemsAccessed (Bind / Sync)", "MFA satisfied by a token claim"],
  skills: [
    "Adversary-in-the-middle session theft (MFA relayed through a proxy)",
    "Opening a case from an identity alert and searching back to the message",
    "Joining proxy POSTs, DNS and Entra sign-in rows on IP, time and session id",
    "Follow-up findings: session replay, a hidden inbox rule and the mail the replayed session opened (MailItemsAccessed Bind against Sync)",
    "Legitimate e-signature service abused by an account the attacker opened",
    "Scoping recipients, accounts and hosts from rows",
  ],
  reference:
    "Microsoft Threat Intelligence, 'Detecting and mitigating a multi-stage AiTM phishing and BEC campaign' (8 June 2023): AiTM pages behind a trusted file or document link, the stolen session cookie replayed from another IP, then inbox rules and BEC; " +
    "Microsoft Threat Intelligence, 'From cookie theft to BEC: Attackers use AiTM phishing sites as entry point to further financial fraud' (12 July 2022): inbox rules that move mail with finance keywords to a little-used folder and mark it read; " +
    "Microsoft Entra ID Protection documentation, risk detection types (unfamiliar sign-in properties, anomalous token, attacker in the middle) and the Session ID attribute of the sign-in logs; " +
    "Wallarm research reported by SecurityWeek, 'DocuSign APIs abused to deliver fake invoices' (November 2024), and DocuSign's own 2021 notice of malicious URLs hidden in legitimate envelopes: real e-signature accounts opened by attackers; " +
    "Proofpoint, 'E-signature phishing attack: near crisis at an electric company' (AitM behind e-signature lures); " +
    "Microsoft Learn, 'Use MailItemsAccessed to investigate compromised accounts' (Bind against Sync, SessionId and ClientIPAddress to tell the attacker's access from the user's).",
};
