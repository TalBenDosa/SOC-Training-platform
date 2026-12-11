import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "recruiter-message-link",
  verdict: "malicious",
  summary:
    "Credential theft through a recruiter persona on the professional network itself, with a cloaked collection page. The lure never touched our mail gateway: 'Marcus Wee' wrote to three Kelvara staff inside Workvine, and Workvine's own notification mails (genuine, from workvine.io) only told them a message was waiting. " +
    "The link in the message points to jobs.workvine-careers.com, registered on 6 December and hosted on a small US VPS. The kit decides per visitor: the analysis sandbox, coming from a cloud address, was sent straight to the real Workvine sign-in on www.workvine.io, which is why the replayed page looks perfect. " +
    "The proxy rows show what s.ong's own browser got: an 8,163-byte page from jobs.workvine-careers.com at 10:05:12 (the real Workvine sign-in is about 41 KB), a POST with a 118-byte body to /session 46 seconds later, and a 302 to the real Workvine feed, where her existing session opened. That is the 'it sent me to my feed' in her report. " +
    "Two minutes later Workvine mailed her a new-sign-in notice for Chrome on Linux from 203.0.113.232, and at 10:12 the same address tried her Kelvara Microsoft 365 account: error 50074 means the password was accepted and only MFA stopped it (500121, number not entered). She reuses the password. " +
    "d.nair opened the same page at 10:16 but sent nothing. Reset s.ong's Microsoft 365 password and revoke her sessions, have her change the Workvine password and sign out of other sessions, block the look-alike domain and the sign-in source, and report the profile and the domain. Do not block workvine.io or its notification sender.",
  indicators: [
    {
      spots: ["e1"], type: "cloaking", weight: "required",
      explain: "The sandbox and the user got different answers from the same host. From the sandbox's cloud address jobs.workvine-careers.com answered with a 302 to www.workvine.io; to her office address it served its own 8,163-byte page. A clean sandbox replay is not a clean verdict when the user's proxy row shows another response.",
      proof: "URLs tool: the link redirects the sandbox to www.workvine.io (0-byte 302). Proxy row 10:05:12: GET of the same link from KT-LT-0112, 200, 8163 bytes, category Newly Registered Domains.",
    },
    {
      spots: ["e1", "e2", "e11", "e12"], type: "lookalike_domain", weight: "required",
      explain: "workvine-careers.com adds a word to the network's name. Workvine's only domain is workvine.io (registrant Workvine Inc. since 2012); the careers host has a redacted registrant at a budget registrar and a single small VPS.",
      proof: "WHOIS workvine-careers.com: NameSilo, redacted, A 203.0.113.230 (AS64596 Quarrion Hosting LLC); WHOIS workvine.io: MarkMonitor, Workvine Inc.",
    },
    {
      spots: ["e7", "e8", "e10"], type: "account_misused", accept: ["odd_timing"], weight: "required",
      explain: "Within seven minutes of her POST, 203.0.113.232 signed in to her Workvine account and then tried her Kelvara account. Entra error 50074 is written after the password was checked and accepted; a wrong password would have been 50126. Number matching stopped it, so the password is in the attacker's hands and must be changed.",
      proof: "Mail search 10:07:44: Workvine new-sign-in notice (Chrome on Linux, Frankfurt, 203.0.113.232). Entra rows 10:12:03 (Interrupted, 50074) and 10:12:47 (Failure, 500121) from 203.0.113.232, Linux user agent, AS64597.",
    },
    {
      spots: ["e2"], type: "credential_request", accept: ["form_offsite"], weight: "bonus",
      explain: "The POST carries a 118-byte body, the size of an email address and a password in two form fields, and is answered with a redirect to the real feed so nothing looks wrong.",
      proof: "Proxy row 10:05:58: POST https://jobs.workvine-careers.com/session, 302, a 118-byte request body, Location https://www.workvine.io/feed/.",
    },
    {
      spots: ["e1", "e2", "e11", "e12"], type: "new_domain", weight: "bonus",
      explain: "Registered on 6 December, certificate and first CT entry the same evening: two days old when the recruiter wrote.",
      proof: "WHOIS 2026-12-06; Let's Encrypt YE1 notBefore 2026-12-06 19:40 UTC; CT first seen 2026-12-06.",
    },
  ],
  decoys: [
    { spot: "s1", explain: "The address bar is the real www.workvine.io. That is where the kit sent the sandbox, not where the user typed her password." },
    { spot: "s2", explain: "The genuine Workvine wordmark on the genuine Workvine page. The replay is clean because the kit chose to show the scanner the real site." },
    { spot: "e9", explain: "Workvine's own notification that a message was waiting, sent from workvine.io's mail servers. It carries no link to the look-alike; the message itself sits inside Workvine." },
    { spot: "e4", explain: "d.nair opened his copy of the page but the proxy shows no POST from his laptop, and Entra shows no sign-in attempt on his account. Nothing to reset." },
    { spot: "e3", explain: "The feed that opened after the POST is the real www.workvine.io with her existing session. It is how the kit hides, not a second collection point." },
    { spot: "s8", explain: "'Forgot password?' on the real page goes to the real reset page. Every link on the replayed page is Workvine's own." },
  ],
  actions: {
    required: [
      { action: "reset_credentials", targets: ["s.ong@kelvara.sg"], wrongTargets: ["d.nair@kelvara.sg"] },
      { action: "block_url", targets: ["workvine-careers.com"], wrongTargets: ["workvine.io", "www.workvine.io"] },
      { action: "block_ip", targets: ["203.0.113.232"], wrongTargets: ["192.0.2.60"] },
      "check_clicks",
      "notify_user",
      "report_brand",
    ],
    wrong: ["isolate_host", "block_sender"],
  },
  scope: {
    recipients: ["s.ong@kelvara.sg", "d.nair@kelvara.sg", "w.chua@kelvara.sg"],
    accounts: ["s.ong@kelvara.sg"],
    hosts: [],
  },
  skills: [
    "Cloaked pages: sandbox replay against the user's proxy rows",
    "Reading a POST in proxy logs (size, timing, redirect)",
    "Entra sign-in error codes as evidence of a correct password",
    "Lures delivered inside a professional network, outside the mail gateway",
  ],
  reference:
    "Fake recruiter personas that open the conversation inside a professional network and move the target to an outside page (ESET and ClearSky on Operation Dream Job and its later waves; FBI IC3 public service announcements on employment scams); kit cloaking that sends scanners and cloud addresses to the real brand site while victims get the copy (Microsoft Threat Intelligence and Proofpoint research on adversary-in-the-middle and credential kits, 2024 and 2025). " +
    "Brands and people are fictional. The scope lists the three staff the recruiter profile wrote to, as the Workvine notifications in the mail search show.",
};
