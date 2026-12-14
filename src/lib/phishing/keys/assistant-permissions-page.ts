import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "assistant-permissions-page",
  verdict: "malicious",
  summary:
    "An illicit consent grant (OAuth consent phishing). The screenshot is a real Nimbus 365 permissions page on login.nimbus365.net: genuine domain, genuine certificate, genuine form, no password box. There is nothing to catch on the page, because the page is not the trick; the app behind it is. " +
    "The tools decide it. The Enterprise apps record shows that 'Clausewren Assistant' has an unverified publisher, a home tenant created on 3 December in Denmark, the app registered the same day, and its only reply URL on clausewren.app, a domain registered on 2 December. " +
    "The audit log shows k.amsel's 'Consent to application' at 10:31:46 granting mail.read and offline_access (a user consent, IsAdminConsent False, which the tenant allows for apps from any publisher). One second later the app redeemed the code from 203.0.113.23, a VPS in Copenhagen that also hosts clausewren.app, and mailbox auditing shows 3,559 MailItemsAccessed operations under the app's ID from that address within twenty minutes, then a refresh at 11:31 and more reads. " +
    "The Inkpath app that another lawyer consented to in November is the control: verified publisher, a home tenant since 2017, a reply URL on the vendor's own domain, file read only, calls from Inkpath's own network. A second recipient opened the same page and pressed Cancel; the sign-in log shows consent_declined and no grant. " +
    "Revoke the grant and remove the app (a password reset alone does not cut off a refresh token issued to an app), block the VPS and the domain, pull the pilot mail from the five mailboxes, and treat what the app read in the matter folders as exposed.",
  indicators: [
    {
      spots: ["e27", "e29", "e22"], type: "app_consent", accept: ["token_granted", "unverified_app", "attacker_account"], weight: "required", decides: true,
      explain:
        "Consent phishing does not steal the password; it asks the user to give an app a key to the mailbox on the real sign-in page. What separates this app from a normal one is only in the app record and the audit log: publisher not verified, a home tenant and an app registration from five days ago, a single reply URL on a domain registered the day before, and permissions to read all mail and keep that access (offline_access) after the browser is closed. " +
        "The audit row is the moment it happened: k.amsel's own 'Consent to application', a user consent (IsAdminConsent False), from the office address at 10:31:46, followed by 'Add service principal' and 'Add delegated permission grant'.",
      proof:
        "Records: Enterprise apps 'Clausewren Assistant': Publisher verification Not verified; Home tenant created 2026-12-03, country Denmark; App registered 2026-12-03 19:42 (UTC); Reply URLs https://clausewren.app/auth/nimbus/callback; Delegated permissions openid, profile, email, offline_access, mail.read. " +
        "Audit log: Consent to application, 2026-12-08 10:31:46 (EST), Actor k.amsel@ellerwyn-legal.ca, IsAdminConsent False, Permissions openid profile email offline_access mail.read, Client IP 192.0.2.101. Sign-in log 10:31:45: consent granted by the user.",
    },
    {
      spots: ["w3", "e1", "e2", "e3", "e4", "e5", "e35", "e7", "e10", "e11", "e12", "e15", "e16"], type: "new_domain", weight: "required", decides: true, accept: ["bad_reputation"],
      explain:
        "The app's only reply URL, the pilot mail's sender and the page the user landed on after consenting are all on clausewren.app. The domain was registered on 2 December behind privacy redaction, its first certificate is from the same evening, its name servers and its single address belong to a VPS provider, and the app registration in Denmark followed the next day. A company offering contract review to law firms with a domain six days old is not a vendor anyone vetted.",
      proof: "Domain lookup: clausewren.app registered 2026-12-02, NameSilo, REDACTED FOR PRIVACY; certificate Let's Encrypt YE1 notBefore 2026-12-02T18:22:51Z; A 203.0.113.23 AS64744 Vesterkrog Cloud ApS. Mail search: pilot@clausewren.app to 5 recipients at 09:58. Proxy: GET https://clausewren.app/pilot/ellerwyn 302 to login.nimbus365.net, then https://clausewren.app/welcome.",
    },
    {
      spots: ["e23", "e26", "e31", "e32"], type: "account_misused", accept: ["token_granted", "data_accessed"], weight: "required", followUp: true,
      explain:
        "Once consent is given the app does not need the user any more. One second after the consent the app's server exchanged the code for tokens from 203.0.113.23 (no device, client secret, python-httpx), and from that address it read the mailbox through the API: 3,559 items opened one by one under the app's ID (Bind; Sync is only recorded for desktop Outlook), including two matter folders. At 11:31 it used the refresh token and read again. The user's password and MFA were never involved, so nothing in her own sign-ins looks wrong.",
      proof:
        "Sign-in log: 10:31:47 and 11:31:52 (EST) Clausewren Assistant, non-interactive, k.amsel@ellerwyn-legal.ca, 203.0.113.23 AS64744 Vesterkrog Cloud ApS, python-httpx/0.28.1, grant authorization_code then refresh_token. " +
        "Audit log (mailbox auditing): MailItemsAccessed, AppId 71459c7d-c787-4285-a40e-be29e80f29be, ClientIPAddress 203.0.113.23, MailAccessType Bind, OperationCount 3,559 (10:32 to 10:51); then Bind again, OperationCount 63 (11:32 to 11:38).",
    },
    {
      spots: ["e14"], type: "token_granted", weight: "bonus",
      explain: "Her browser posted the consent form to login.nimbus365.net/common/consent at 10:31:45: she granted the app its permissions there, without typing a password.",
    },
    {
      spots: ["e12"], type: "user_clicked", weight: "bonus",
      explain: "Her browser opened the pilot link from the mail at 10:30:58.",
    },
    {
      spots: ["s16"], type: "unverified_app", accept: ["attacker_account"], weight: "bonus",
      explain: "The consent screen marks the app 'unverified': its publisher has not proven who it is through the partner programme. On its own that is common for small vendors; next to a brand-new multi-tenant app asking for mail.read and offline access, it is a reason to check the app record before anyone consents.",
    },
  ],
  decoys: [
    { spot: "s1", explain: "The address is the real login.nimbus365.net with a valid certificate. In consent phishing the page always is: the attacker never hosts it, which is why a URL check passes. The redirect_uri inside the address is the only part that points elsewhere." },
    { spot: "s6", explain: "'Read your mail' is Nimbus's own wording for the mail.read permission. Every mail add-in, the firm's own archiving tool included, shows the same line. The wording is not the problem; who is asking is." },
    { spot: "s7", explain: "'Maintain access to data you have given it access to' is the standard text for offline_access, which most real apps request. It matters here because it is what let the app keep reading after the user closed the tab." },
    { spot: "s11", explain: "The Accept form posts to login.nimbus365.net/common/consent, Nimbus's own endpoint. No password, no field to fill in. Nothing on the page itself can be faulted." },
    { spot: "e28", explain: "Inkpath for Nimbus 365 is the yardstick of a vetted app: verified publisher (partner 4410287, publisher domain inkpath.net), home tenant since 2017, registered in 2019, reply URL on app.inkpath.net, file read only, certificate credential." },
    { spot: "e30", explain: "m.dhaliwal's consent to Inkpath on 12 November is the same kind of user consent, from the same office address. A consent row is not suspicious in itself; the app it names decides." },
    { spot: "e20", explain: "Non-interactive sign-ins with no device are normal for a connected app: Inkpath refreshes its token from its own network (198.51.100.141, AS64634 Inkpath Systems Ltd.), with a certificate." },
    { spot: "e24", explain: "The same Inkpath refresh later in the morning, from the same Inkpath address with the same connector agent." },
    { spot: "e21", explain: "r.thibodeau opened the same pilot link and the same page, then pressed Cancel: consent_declined, no grant, no app sign-in afterwards. He was targeted (scope him as a recipient), but his account was not used." },
  ],
  clears: [
    { spots: ["e18", "e25", "e19", "e33"], reason: "usual_pattern", explain: "The two lawyers' own Nimbus Mail sessions from their managed laptops at the office address, and k.amsel's mail client reading her inbox from 192.0.2.101. This is how her mailbox is normally used." },
    { spots: ["w1"], reason: "brand_owned_domain", accept: ["real_infrastructure"], explain: "nimbus365.net is the work suite's own domain since 2009, registrant Nimbus Software Ltd., with an organisation-validated certificate." },
  ],
  actions: {
    required: [
      { action: "revoke_app_consent", alt: ["revoke_downstream"], targets: ["k.amsel@ellerwyn-legal.ca"], wrongTargets: ["m.dhaliwal@ellerwyn-legal.ca", "r.thibodeau@ellerwyn-legal.ca"] },
      "disable_oauth_app",
      "escalate_legal",
      { action: "block_ip", targets: ["203.0.113.23"], wrongTargets: ["192.0.2.101", "198.51.100.141", "192.0.2.105"] },
      { action: "block_url", targets: ["clausewren.app"], wrongTargets: ["nimbus365.net", "login.nimbus365.net", "inkpath.net"] },
      "purge_mailboxes",
      "check_clicks",
      "notify_user",
      { action: "block_sender", targets: ["pilot@clausewren.app"], wrongTargets: ["ellerwyn-legal.ca", "nimbus365.net"], optional: true },
      { action: "reset_credentials", optional: true },
      { action: "report_brand", optional: true },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "isolate_host", "genuine_go_ahead"],
  },
  // R7 playtest (tier3): what comes first at expert.
  firstStep: {
    actions: ["revoke_app_consent", "disable_oauth_app"],
    explain: "The app is still reading the mailbox with its refresh token, and a password reset does not end a consented app's token. Cut the app off first (revoke the grant, or disable the app for everyone); the purge, the blocks and the legal review can follow.",
  },
  scope: {
    recipients: ["k.amsel@ellerwyn-legal.ca", "r.thibodeau@ellerwyn-legal.ca", "a.mcrae@ellerwyn-legal.ca", "d.ferland@ellerwyn-legal.ca", "h.lavoie@ellerwyn-legal.ca"],
    accounts: ["k.amsel@ellerwyn-legal.ca"],
    hosts: [],
  },
  keyTerms: ["OAuth consent and scopes"],
  skills: [
    "Illicit consent grants (OAuth consent phishing) on the real identity provider",
    "Reading an enterprise app record: publisher verification, home tenant, reply URLs, permissions",
    "Finding 'Consent to application' in the audit log",
    "Following an app's token through non-interactive sign-ins and MailItemsAccessed",
    "Why a password reset does not end app access",
  ],
  reference:
    "Microsoft Learn, 'Detect and remediate illicit consent grants' (Defender for Office 365, https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants): search the audit log for 'Consent to application', check IsAdminConsent, inventory the grants, remove the delegated permission grant; normal remediation such as a password reset is not effective against this attack. " +
    "Microsoft incident response playbook 'App consent grant investigation' (https://learn.microsoft.com/en-us/security/compass/incident-response-playbook-app-consent). " +
    "Proofpoint Threat Research, 'Microsoft OAuth App Impersonation Campaign Leads to MFA Phishing' (July 2025, https://www.proofpoint.com/us/blog/threat-insight/microsoft-oauth-app-impersonation-campaign-leads-mfa-phishing): over 50 fake apps posing as business tools, consent screens asking for basic profile and offline access. Organisations, people and the work suite are fictional.",
};
