import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "sso-session-page",
  verdict: "malicious",
  summary:
    "A copy of our sign-in page on a look-alike domain, reached through an open redirect. The email link started on go.meetro.io (found in the mail search and the proxy log, not on the page), a webinar platform our filter allows, which forwards to any address in its u= parameter. " +
    "The landing host is login.pakkasranta-games.com. On sight it is plausible: the company is Pakkasranta Games Oy, the GitHub organisation is pakkasranta-games, and the studio really runs a second domain (pakkasrantagames.com, for player accounts). Only the tools settle it: WHOIS shows pakkasranta-games.com registered and certified on 2026-12-07 by a stranger behind a privacy service on a Dutch hosting network, while pakkasranta.com and pakkasrantagames.com belong to Pakkasranta Games Oy since 2014 and 2016; the Okta custom-domain record names login.pakkasranta.com as our sign-in address, and every earlier sign-in in the proxy log went there. This is the 0ktapus pattern (company-sso, company-okta, the company's own name as a new domain). The username was pre-filled for t.salmi. " +
    "The kit cloaks itself: our sandbox, coming from a hosting address, was sent to the public www.pakkasranta.com and saw nothing, and a residential replay got a CAPTCHA. " +
    "The web proxy log for t.salmi shows what his browser really reached: the sign-in page on the look-alike host, a POST of the form to /idp/idx/identify on that host, a push challenge and two polls for the push answer (the same calls the real sign-in widget makes), then the same page again. " +
    "The Okta log shows the outcome: right after t.salmi entered his password and approved the push, a session for him was created from 203.0.113.160, the same server that hosts the page, still with his own browser's user agent because the page relayed it; " +
    "49 seconds later the same session was replayed from that server with another browser (a Windows user agent) and used to reach AWS and GitHub. The page sat between him and our real sign-in and kept the session (adversary-in-the-middle), so MFA did not stop it. " +
    "The downstream audit logs show what the session did there. In AWS, IAM Identity Center logged GetRoleCredentials for the DevOpsEngineer role in pakkasranta-prod from 203.0.113.160 with that Windows browser, and the role session t.salmi@pakkasranta.com, created at that second, then ran the AWS command line from the same address: who am I, list the buckets, list the secrets, and read two build secrets (the store publishing key and the code-signing passphrase). " +
    "In GitHub, the enterprise SAML response for his account came from 203.0.113.160 one second after the Okta SSO row, and the same session downloaded ZIP archives of three private repositories, infra-live, build-pipelines and client-core. Those two secrets must be rotated and the repositories treated as copied. " +
    "m.korhonen got the same mail and opened the page at 10:58:08, but his next requests went to our real login.pakkasranta.com, his Okta session stayed on the office address, and no POST from him reached the look-alike host and no Okta session for him came from 203.0.113.160: he did not sign in on it, so his account stays out of scope. " +
    "Two values join the rows: the client IP of the Okta rows, 203.0.113.160, is the A record of the phishing host, and the session id of the replayed rows (e7 to e9) is the one Okta opened for him at 10:56:04 (e10), after the relayed password, and his push completed at 10:56:12 (Okta writes user.session.start once the first factor is verified, so it comes before the push rows). " +
    "Proven or inferred: inside Okta every hop shares that session id. From Okta to AWS there is no shared session or assertion id: Okta's System Log does not write the SAML assertion ID, and IAM Identity Center's sign-in events carry their own AuthWorkflowID. The strongest real join is a value: Okta sent the app username t.salmi@pakkasranta.com as the SAML NameID (the app's Sign On record e70, and the AppUser in the Okta SSO row e8), IAM Identity Center writes the incoming NameID as UserName in UserAuthentication (e67), and the identity store maps that user to userId 3448b4d8-... (e68), which every later sso.amazonaws.com row carries; the same client IP, the replay's Windows browser and the SP-initiated order (AWS CredentialChallenge, then Okta's sign-on policy and SSO, then AWS CredentialVerification in the same second) back it up. To GitHub the join is the same: the NameID in business.sso_response, the IP and the second. Say in the report that the session link across products is inferred from these values. The same goes for the CloudTrail CredentialChallenge one second before Okta's ALLOW: Identity Center writes it when it sends the browser to the identity provider, so it is expected to come first. " +
    "Revoke his sessions, reset, block, and scope the other recipients.",
  indicators: [
    {
      spots: ["e1", "e13"], type: "user_clicked", weight: "bonus",
      explain: "t.salmi opened the link at 10:55:31: the meetro redirect was his own click, and every row after it follows from it.",
      proof: "Proxy: 2026-12-08 10:55:31, t.salmi, GET go.meetro.io/r, 302.",
    },
    {
      spots: ["s1", "s5", "s9", "e1", "e12", "e13", "e14", "e2", "e15", "e16", "e3", "e17", "e18", "e19", "e20", "e4", "e22", "e23", "e24", "e25", "e26", "e27", "e28", "e29", "e30"], type: "lookalike_domain", weight: "bonus",
      explain: "login.pakkasranta-games.com carries our full company name, on a different registrable domain (pakkasranta-games.com) from our real pakkasranta.com. On its own that is a question, not an answer: the studio does run a second domain (pakkasrantagames.com), and a company can register another one for its own sign-in. Here the WHOIS and DNS answer it (a stranger's registration the day before, hosting name servers), and the Okta custom-domain record and every earlier sign-in use login.pakkasranta.com.",
      proof: "URL tool and proxy rows: host login.pakkasranta-games.com; WHOIS pakkasranta-games.com: NiceNIC, registrant redacted, ns1/ns2.dravonhost.net, against pakkasranta.com and pakkasrantagames.com (Pakkasranta Games Oy, Gandi); Records: Okta custom URL domain login.pakkasranta.com; t.salmi's morning sign-in (proxy e11) went to login.pakkasranta.com.",
    },
    {
      spots: ["s1", "s5", "s9", "e1", "e12", "e13", "e14", "e2", "e15", "e16", "e3", "e17", "e18", "e19", "e20", "e4", "e22", "e23", "e24", "e25", "e26", "e27", "e28", "e29", "e30", "w1"], type: "new_domain", weight: "required", decides: true,
      explain: "pakkasranta-games.com was registered the day before the email, by a registrant hidden behind a privacy service at a registrar we do not use, on a hosting provider's name servers, with a certificate issued the same day. Our own domain has been ours since 2014, at Gandi, on our own DNS.",
      proof: "WHOIS pakkasranta-games.com 2026-12-07, NiceNIC, REDACTED FOR PRIVACY, ns1/ns2.dravonhost.net; Let's Encrypt certificate notBefore 2026-12-07; CT first seen 2026-12-07; the web proxy categorised it 'Newly Registered Domain' in t.salmi's proxy log.",
    },
    {
      spots: ["s6"], type: "prefilled_victim", weight: "required",
      explain: "The username arrives through login_hint in the link, so each recipient gets a page addressed to them. It makes the page feel like a real session time-out.",
      proof: "URL tool: login_hint=t.salmi%40pakkasranta.com in the u= parameter and the first hop; proxy log: t.salmi's browser loaded /signin/verify?login_hint=t.salmi%40pakkasranta.com.",
    },
    {
      spots: ["s5", "e2", "e15", "e16", "e3", "e6", "e10", "e7", "e8", "e9", "e58", "e59", "e60"], type: "aitm_proxy", accept: ["credentials_submitted"], weight: "required", decides: true,
      explain: "t.salmi's browser never talked to login.pakkasranta.com during the sign-in: it posted his password and the push verification to the look-alike host, and Okta saw the sign-in come from that host's IP. " +
        "That is a relay page that passes the credentials and push through and keeps the session cookie. The sandbox cannot show it, because the kit sends scanners to the real homepage; the proxy log can.",
      proof: "Proxy log: 10:56:04 POST login.pakkasranta-games.com/idp/idx/identify, 10:56:05 POST /idp/idx/challenge, 10:56:09 and 10:56:13 POST /idp/idx/authenticators/poll, no request to login.pakkasranta.com; Okta log: user.session.start at 10:56:04, the sign-on policy CHALLENGE and the push sent at 10:56:05, auth_via_mfa and user.authentication.verify SUCCESS at 10:56:12, all from 203.0.113.160 (the A record of that host) with his own Mac user agent, relayed by the page; from 10:57:01 the same session id 102Rk8wXe5JmN0aBbX37kaBed is used from that IP with a Windows user agent for app sign-on to AWS and GitHub.",
    },
    {
      spots: ["e1"], type: "open_redirect", weight: "bonus",
      explain: "The link began on go.meetro.io, a webinar platform our filter allows, and that site forwards to any address given in u=. The trusted first hop got the link past the mail and web filters. It shows in the email body in the mail search and in the first proxy row, not on the saved page.",
      proof: "URL tool and proxy log: go.meetro.io answers 302 straight to the value of u=, no interstitial.",
    },
    {
      spots: ["s1"], type: "cert_issue", weight: "bonus",
      explain: "A free certificate one day old on a page that presents itself as our identity provider. The padlock only says the connection is encrypted.",
    },
    {
      spots: ["s4"], type: "urgency", weight: "bonus",
      explain: "'Your session has ended' gives a reason to sign in at once without checking the address.",
    },
    {
      spots: ["e7", "e8", "e9", "e10", "e6", "e61"], type: "account_misused", weight: "required", followUp: true,
      explain: "The session t.salmi's push completed at 10:56:12 is then used from the phishing server with another browser: app sign-on to AWS IAM Identity Center and to GitHub, each after its sign-on policy check. He did none of that; the session is in someone else's hands.",
      proof: "Okta rows 10:56:04 to 10:58:31: one session id from 203.0.113.160, his Mac user agent while the page relays his sign-in, a Windows user agent from 10:57:01.",
    },
    {
      spots: ["e46", "e47", "e48", "e49", "e50", "e51", "e62", "e63", "e64", "e65", "e66", "e67"], type: "account_misused", weight: "required", followUp: true,
      explain:
        "What the session did in AWS. The replayed Okta session signed in to the AWS access portal from 203.0.113.160 with the Windows browser: AWS sign-in sent the browser to Okta (CredentialChallenge, EXTERNAL_IDP), accepted Okta's answer for the user 3448b4d8-... (CredentialVerification, UserAuthentication) in the same second as the Okta SSO row, and opened the portal (Authenticate). The identity store names that user t.salmi@pakkasranta.com. The session then listed the accounts and the roles in pakkasranta-prod (ListAccounts, ListAccountRoles), and then asked for temporary keys for the DevOpsEngineer role: GetRoleCredentials is the access portal call that hands them out. " +
        "The keys it got show up straight away: an AssumedRole session AWSReservedSSO_DevOpsEngineer_.../t.salmi@pakkasranta.com whose creationDate is that same second, used from the same address by the AWS command line on Linux (t.salmi works on a Mac). " +
        "It checked who it was, listed the buckets and the secrets, and read two secrets with GetSecretValue. Reading a secret's value is the loss: rotate prod/build/store-publish-key and prod/build/code-signing-passphrase, then revoke his role sessions.",
      proof:
        "Audit (CloudTrail, time column in EET, eventTime in UTC): 2026-12-08T08:57:00Z signin.amazonaws.com CredentialChallenge (CredentialType EXTERNAL_IDP, the portal sends the browser to Okta), 08:57:02 CredentialVerification and UserAuthentication for userId 3448b4d8-... (UserName t.salmi@pakkasranta.com, the same AuthWorkflowID), 08:57:03 sso.amazonaws.com Authenticate, 08:57:05 ListAccounts, 08:57:31 ListAccountRoles accountId 731958402617, 08:57:39 GetRoleCredentials, userIdentity IdentityCenterUser 3448b4d8-..., roleName DevOpsEngineer, accountId 731958402617, sourceIPAddress 203.0.113.160, Chrome/158 on Windows; the identity store record ties userId 3448b4d8-a0e1-70c4-5f2e-9c1d7b6a0e42 to UserName t.salmi@pakkasranta.com; " +
        "08:57:52 GetCallerIdentity, 08:58:01 ListBuckets, 08:58:09 ListSecrets, 08:58:17 GetSecretValue secretId prod/build/store-publish-key, 08:58:24 GetSecretValue prod/build/code-signing-passphrase, all by arn:aws:sts::731958402617:assumed-role/AWSReservedSSO_DevOpsEngineer_6f0c1e2a9b47d3c5/t.salmi@pakkasranta.com, creationDate 2026-12-08T08:57:39Z, from 203.0.113.160, userAgent aws-cli/2.31.4 ... os/linux. Okta: 10:57:02 EET (08:57:02 UTC) SSO to AWS IAM Identity Center in session 102Rk8wXe5JmN0aBbX37kaBed.",
    },
    {
      spots: ["e54", "e55", "e56", "e57"], type: "account_misused", weight: "required", followUp: true,
      explain:
        "What the session did in GitHub. business.sso_response is GitHub's record of a SAML sign-in to the enterprise: his account tsalmi_pakkasranta, from 203.0.113.160 with the Windows browser, one second after Okta logged the SSO to GitHub in the replayed session. " +
        "Within a minute the same address and browser downloaded source archives (repo.download_zip) of three private repositories: the infrastructure code, the build pipelines and the game client. His own GitHub sign-in that morning came from the office with his Mac browser. Treat the three repositories as copied: look in them for credentials and rotate what you find.",
      proof:
        "Audit (GitHub): 2026-12-08T08:58:32Z business.sso_response, actor tsalmi_pakkasranta, actor_ip 203.0.113.160, actor_location NL, name t.salmi@pakkasranta.com; repo.download_zip at 08:59:05 (pakkasranta-games/infra-live), 08:59:21 (build-pipelines), 08:59:40 (client-core), same actor, IP and user agent. " +
        "Compare 06:43:20 UTC (08:43:20 EET) business.sso_response from 192.0.2.58 with his Mac user agent (Okta 08:43:19 EET in his own session). Okta: 10:58:31 EET SSO to GitHub Enterprise Cloud from 203.0.113.160.",
    },
    {
      spots: ["e50", "e51", "e55", "e56", "e57"], type: "data_accessed", weight: "required", followUp: true,
      explain: "What left: the values of two production secrets (the store publishing key and the code-signing passphrase) and ZIP archives of three private repositories. Treat all of it as copied: the secrets and anything stored in the repositories must be rotated, and the AWS role sessions revoked, because a password reset does not touch either.",
      proof: "Audit (CloudTrail): 08:58:17 and 08:58:24 GetSecretValue prod/build/store-publish-key and prod/build/code-signing-passphrase from 203.0.113.160; Audit (GitHub): repo.download_zip 08:59:05, 08:59:21, 08:59:40 by tsalmi_pakkasranta from 203.0.113.160.",
    },
    {
      spots: ["e18", "e20"], type: "user_clicked", weight: "bonus",
      explain: "m.korhonen opened the link too, at 10:58:07, and the look-alike page loaded for him. His next rows go to our real login.pakkasranta.com and his Okta session stays on the office address; no form POST of his reached the page.",
      proof: "Proxy: 10:58:07 m.korhonen GET go.meetro.io/r, 302; 10:58:08 GET login.pakkasranta-games.com/signin/verify, 200; then 10:58:46 GET login.pakkasranta.com/app/UserHome.",
    },
    {
      spots: ["t1"], type: "mass_recipients", weight: "bonus",
      explain: "Message trace: the same message went to 10 people in the studio at 10:51, one of them bounced. A short, chosen list rather than a blast, but the same lure to every developer is a campaign.",
    },
  ],
  decoys: [
    { spot: "e5", explain: "t.salmi's genuine morning sign-in from the office address on his Mac. It is the baseline: compare the IP and user agent with the rows after 10:56." },
    { spot: "s2", explain: "The logo and layout are pixel-identical to our real page. A relay page shows the real page, so appearance proves nothing either way." },
    { spot: "s10", explain: "The Help link goes to the genuine www.pakkasranta.com help article; it was copied unchanged." },
    { spot: "s8", explain: "'Keep me signed in' is a normal option on our real sign-in page." },
    { spot: "e53", explain: "The build service account cloning client-core from the office address with git, four seconds after t.salmi started the nightly build at 10:14:08 EET. A clone by the build account is how every build starts." },
    { spot: "s11", explain: "The 'authorised staff' notice is the standard footer text of our real sign-in page, copied with the rest of it. It is neither a tell nor proof." },
  ],
  clears: [
    {
      spots: ["e42", "e43", "e45", "e21"], reason: "usual_pattern", accept: ["opened_no_data"],
      explain: "m.korhonen after he loaded the page: his browser goes to our real login.pakkasranta.com, he opens Google Workspace from his Okta dashboard, and Okta logs that SSO in his own session 102Hc4pV..., the one he opened with his push at 09:12 from the office address, with his own browser. No POST from him to the look-alike host and no Okta session for him from 203.0.113.160: he looked and left, so his account is not in scope.",
    },
    {
      spots: ["e44", "e52", "e41"], reason: "usual_pattern",
      explain: "t.salmi's own GitHub sign-in that morning: Okta SSO at 08:43:19 EET in his session from the office, the SAML POST from his Mac through the proxy, and GitHub's business.sso_response from 192.0.2.58 with his Mac browser. The baseline the 08:58:32 UTC response from 203.0.113.160 does not match.",
    },
  ],
  actions: {
    required: [
      "harden_sign_in",
      { action: "reset_credentials", targets: ["t.salmi@pakkasranta.com"], wrongTargets: ["m.korhonen@pakkasranta.com"] },
      { action: "revoke_downstream", targets: ["t.salmi@pakkasranta.com"], wrongTargets: ["m.korhonen@pakkasranta.com"] },
      { action: "block_url", targets: ["pakkasranta-games.com"] },
      { action: "block_ip", targets: ["203.0.113.160"] },
      "check_clicks",
      "purge_mailboxes",
      "rotate_secrets",
      "revoke_cloud_credentials",
      "revoke_code_host_tokens",
      "hunt_cloud_persistence",
      "escalate_management",
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "isolate_host", "genuine_go_ahead"],
  },
  // R7 playtest (tier3): what comes first at expert.
  firstStep: {
    actions: ["reset_credentials", "revoke_cloud_credentials", "revoke_downstream", "revoke_code_host_tokens", "rotate_secrets"],
    explain: "The attacker holds a live identity provider session, a production role session, a code-hosting session and the code-signing passphrase. Containment comes first, and these steps run in the same minute, so any of them counts as first: end the identity provider session, deny the cloud role sessions already issued (they outlive a password reset), end the code-hosting sessions, or start the rotation of the signing material. A purge or a block of the look-alike leaves the attacker inside.",
  },
  scope: {
    recipients: ["t.salmi@pakkasranta.com", "m.korhonen@pakkasranta.com", "j.nieminen@pakkasranta.com", "s.lahtinen@pakkasranta.com", "o.vuorela@pakkasranta.com", "k.hamalainen@pakkasranta.com", "p.anttila@pakkasranta.com", "sre-oncall@pakkasranta.com", "l.ruotsalainen@pakkasranta.com"],
    accounts: ["t.salmi@pakkasranta.com"],
    hosts: [],
  },
  keyTerms: ["user.session.start (Okta)", "GetRoleCredentials", "Okta behaviors, risk and threatSuspected"],
  skills: ["Look-alike domains built from the company's own name: WHOIS, name servers, the IdP's custom-domain record and the IdP log decide, not the name", "Open redirects on allowed sites", "Certificate transparency dates", "Sandbox cloaking and the proxy log", "Reading the IdP sign-in log after a reported click", "Following a stolen SSO session into CloudTrail (GetRoleCredentials, the role session) and the GitHub audit log", "Deciding from the logs whether a second recipient signed in"],
  reference:
    "Server-side cloaking that sends scanners to the impersonated brand's real site or a CAPTCHA, as described in Sekoia's Tycoon 2FA analysis (2024) and Proofpoint reporting on traffic distribution systems; " +
    "open-redirect delivery as in Microsoft's 'Widespread credential phishing campaign abuses open redirector links' (Aug 2021); look-alike sign-in domains of the form company-sso and company-okta registered for each target (Group-IB, 'Roasting 0ktapus', 2022); adversary-in-the-middle session theft as in Microsoft Threat Intelligence 'From cookie theft to BEC' (Jul 2022) and Sekoia's Tycoon 2FA analysis (2024); " +
    "SSO sessions taken from an identity provider and used against cloud consoles and code hosting: Okta's reporting on Scatter Swine (the 0ktapus campaign named by Group-IB, 2022) and on cross-tenant impersonation (2023); " +
    "AWS IAM Identity Center user guide, 'Username in sign-in CloudTrail events' (for an external IdP, UserName is the nameID of the incoming SAML assertion), 'IAM Identity Center information in CloudTrail' (access portal events GetRoleCredentials, Federate), 'Understanding IAM Identity Center sign-in events' and 'Example events for IAM Identity Center sign-in scenarios' (signin.amazonaws.com CredentialChallenge, CredentialVerification and UserAuthentication with CredentialType EXTERNAL_IDP), the Identity Store API DescribeUser and the CloudTrail userIdentity element; GitHub Docs, 'Audit log events for your enterprise' (business.sso_response, repo.download_zip, git.clone).",
};
