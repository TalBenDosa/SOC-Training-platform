import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "recruiter-message-link",
  verdict: "malicious",
  summary:
    "Credential theft through a recruiter persona on the professional network itself, with a cloaked collection page. The lure never touched our mail gateway: 'Marcus Wee' wrote to three Kelvara staff inside Workvine, and Workvine's own notification mails (genuine, from workvine.io, authentication passing) only told them a message was waiting. " +
    "The ticket holds her words and nothing else, and the page she names is the real Workvine sign-in. The link exists only in her proxy rows: at 10:05:12 her browser, coming from a Workvine page, loaded jobs.workvine-careers.com/r/48213, an 8,163-byte page (the real Workvine sign-in is about 41 KB), and 46 seconds later sent a POST with a 118-byte body to /session, answered with a 302 to the real Workvine feed, where her existing session opened. That is the 'it sent me to my feed' in her report. " +
    "The same link replayed in the sandbox, from a cloud address, is sent straight to www.workvine.io: the kit shows scanners the real site. " +
    "The proof that the POST carried a working password is a join of two sources on one IP. At 10:07 Workvine mailed her a new-sign-in notice for Chrome on Linux from 203.0.113.232 (open it from the mail search). At 10:12 the same 203.0.113.232, with a Linux user agent, tried her Kelvara Microsoft 365 account: error 50074 is written after the password was accepted, and only number matching stopped it (500121, number not entered). She reuses the password. " +
    "No one else at Kelvara reached the page. Reset s.ong's Microsoft 365 password and revoke her sessions, have her change the Workvine password and sign out of other sessions, block the careers domain and the sign-in source, and report the profile and the domain. Do not block workvine.io or its notification sender.",
  indicators: [
    {
      // Wave O (R9 playtest, tier2): the recruiter account on the real platform, with its own label.
      spots: ["e14", "e15", "e16"], type: "attacker_account", accept: ["compromised_sender"], weight: "bonus",
      explain:
        "The lure came through Workvine's real messaging: Workvine's own notifications (aligned DKIM for workvine.io) tell three treasury staff within six minutes that 'Marcus Wee' wrote to them, and the link sat in his message inside Workvine. Workvine did nothing wrong; the account behind the messages is the attacker's. No record here shows whether 'Marcus Wee' is a profile the attacker opened or a real recruiter's account he took over, so either label counts. What the rows do show is the pattern: one 'recruiter' writing to several people in the same team the same morning.",
      proof: "Mail search: 09:38:19, 09:41:02 and 09:44:37, messages-noreply@workvine.io to s.ong, d.nair and w.chua, 'Marcus Wee sent you a new message'; open the first: genuine Workvine mail, DKIM d=mail.workvine.io pass. Proxy 09:40:52: s.ong reads the thread on www.workvine.io, then at 10:05:12 opens jobs.workvine-careers.com with referer https://www.workvine.io/.",
    },
    {
      spots: ["e3"], type: "user_clicked", weight: "bonus",
      explain: "s.ong opened the job link at 10:05:12 from the Workvine site, so the page reached her own browser, not only the scanner.",
      proof: "Proxy: 2026-12-08 10:05:12, s.ong@kelvara.sg, KT-LT-0112, GET jobs.workvine-careers.com, 200.",
    },
    {
      spots: ["e10", "e11", "e17"], type: "account_misused", accept: ["odd_timing"], weight: "required", decides: true, followUp: true,
      explain: "Two sources, one address. Workvine's own sign-in notice names 203.0.113.232 (Chrome on Linux, Frankfurt) two minutes after her POST; five minutes later the same 203.0.113.232 signs in to her Kelvara account with the right password. Entra writes 50074 only after the password was checked and accepted; a wrong password is 50126. Her own sign-ins come from the office address with Windows Chrome. Neither row alone proves the theft; the shared IP does.",
      proof: "Mail search: the 10:07:44 row opens Workvine's 'New sign-in' notice, IP address 203.0.113.232, Chrome on Linux. Sign-ins: Entra rows 10:12:03 (Interrupted, 50074) and 10:12:47 (Failure, 500121) from 203.0.113.232, Linux user agent, AS64597.",
    },
    {
      spots: ["e5"], type: "credentials_submitted", accept: ["form_offsite", "credential_request"], weight: "required", decides: true,
      explain: "Her browser sent a form to the careers host: a POST with a 118-byte body, the size of an email address and a password in two fields, answered with a redirect to the real feed so nothing looked wrong.",
      proof: "Proxy row 10:05:58: POST https://jobs.workvine-careers.com/session, 302, request body 118 bytes, Location https://www.workvine.io/feed/.",
    },
    {
      spots: ["e3"], type: "cloaking", weight: "required",
      explain: "The sandbox and the user got different answers from the same link. From the sandbox's cloud address jobs.workvine-careers.com answered with a 302 to www.workvine.io; to her office address it served its own 8,163-byte page. A clean sandbox replay is not a clean verdict when the user's proxy row shows another response.",
      proof: "URLs tool: the sandbox run of the link from the proxy row gets a 0-byte 302 to www.workvine.io. Proxy row 10:05:12: GET of the same link from KT-LT-0112, 200, 8,163 bytes.",
    },
    {
      spots: ["e3", "e4", "e5", "w3"], type: "lookalike_domain", weight: "required",
      explain: "workvine-careers.com adds a word to the network's name. Workvine's domain is workvine.io (registrant Workvine Inc. since 2012); the careers host has a redacted registrant at a budget registrar and a single small VPS.",
      proof: "Domain lookup / WHOIS workvine-careers.com: NameSilo, redacted, A 203.0.113.230 (AS64596 Quarrion Hosting LLC); WHOIS workvine.io: MarkMonitor, Workvine Inc.",
    },
    {
      spots: ["e3", "e4", "e5", "w3"], type: "new_domain", weight: "bonus",
      explain: "workvine-careers.com was registered on 6 December, certificate and first CT entry the same evening: two days old when the recruiter wrote.",
      proof: "WHOIS workvine-careers.com 2026-12-06; Let's Encrypt YE1 notBefore 2026-12-06 19:40 UTC; CT first seen 2026-12-06.",
    },
  ],
  decoys: [
    { spot: "s2", explain: "The genuine Workvine wordmark on the genuine Workvine page." },
    { spot: "e6", explain: "The feed that opened after the POST is the real www.workvine.io with her existing session. It is how the kit hides, not a second collection point." },
    { spot: "e2", explain: "Reading the recruiter's message on www.workvine.io. The thread is where the link was, but the row is Workvine's own messaging page." },
    { spot: "s8", explain: "'Forgot password?' on the real page goes to the real reset page. Every link on this page is Workvine's own." },
  ],
  clears: [
    {
      // R7 playtest (tier3): the artifact is the genuine site she named; marking it benign is right, not a trap.
      spots: ["s1"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "The address bar is the real www.workvine.io, the site she names, opened by our sandbox for comparison. Checked benign is right for this page: it is not where she typed her password. The page she saw is in the proxy log.",
    },
    {
      spots: ["e8"], reason: "usual_pattern",
      explain: "Her 08:52 sign-in: office address 192.0.2.60, Windows Chrome, number matching passed. This is her normal pattern, and it is what makes the 10:12 rows from 203.0.113.232 on Linux stand out.",
    },
  ],
  actions: {
    required: [
      { action: "reset_credentials", targets: ["s.ong@kelvara.sg"], wrongTargets: ["d.nair@kelvara.sg"] },
      { action: "block_url", targets: ["workvine-careers.com"], wrongTargets: ["workvine.io", "www.workvine.io"] },
      { action: "block_ip", targets: ["203.0.113.232"], wrongTargets: ["192.0.2.60"] },
      "reset_outside_account",
      "check_clicks",
      "notify_user",
      "report_brand",
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "isolate_host", "block_sender", "genuine_go_ahead"],
  },
  // R7 playtest (tier3): what comes first at expert.
  firstStep: {
    actions: ["reset_credentials"],
    explain: "Her reused password signs in to our identity provider, and the attacker already tried it: only number matching stopped the sign-in. Reset it and revoke her sessions first; the blocks and the report to the platform do not stop someone who holds a working password.",
  },
  scope: {
    recipients: ["s.ong@kelvara.sg", "d.nair@kelvara.sg", "w.chua@kelvara.sg"],
    accounts: ["s.ong@kelvara.sg"],
    hosts: [],
  },
  keyTerms: ["Number matching", "Client IP (sign-in log)"],
  skills: [
    "Finding the link in the user's proxy rows when the ticket has none",
    "Joining two sources on one IP (a service's sign-in notice and the IdP log)",
    "Cloaked pages: sandbox replay against the user's proxy rows",
    "Entra sign-in error codes as evidence of a correct password",
  ],
  reference:
    "Fake recruiter personas that open the conversation inside a professional network and move the target to an outside page (ESET and ClearSky on Operation Dream Job and its later waves; FBI IC3 public service announcements on employment scams); kit cloaking that sends scanners and cloud addresses to the real brand site while victims get the copy (Microsoft Threat Intelligence and Proofpoint research on adversary-in-the-middle and credential kits, 2024 and 2025). " +
    "Brands and people are fictional. The scope lists the three staff the recruiter profile wrote to, as the Workvine notifications in the mail search show.",
};
