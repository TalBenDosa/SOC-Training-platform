# Evidence ledger: ai-helpdesk-agent-tap-reset (solo)

Attack class: an internal IT help-desk AI agent (its own service principal, holding the right to register
authentication methods) is steered by untrusted self-service-portal text into issuing a Temporary Access
Pass for a privileged IT admin, with no human approval. The admin account then signs in with the TAP from
the attacker's address, registers a new authenticator, and adds an application credential (persistence).
Defender telemetry only: Entra sign-in and audit logs, ServiceNow, Microsoft Sentinel alerts. No injection
text, no TAP value, no secret value.

## Sources
- S1 Microsoft Learn, Configure a Temporary Access Pass (which roles create a TAP - Authentication
  Administrator / Privileged Authentication Administrator; lifetimes; one TAP per user; sign-in uses the TAP).
  https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-temporary-access-pass
- S2 Microsoft Learn, Graph create temporaryAccessPassMethod (delegated/application permissions
  UserAuthenticationMethod.ReadWrite.All; roles Authentication Administrator / Privileged Authentication
  Administrator for app-on-behalf; isUsableOnce / lifetimeInMinutes / methodUsabilityReason).
  https://learn.microsoft.com/en-us/graph/api/authentication-post-temporaryaccesspassmethods?view=graph-rest-1.0
- S3 Microsoft Learn, Security operations for privileged accounts (Activity "Admin registered security
  info", Status reason "Admin registered temporary access pass method for user", Category UserManagement,
  Initiated by / Target = UPN; "Changes to authentication methods" Service=Authentication Method; "Added
  credentials to existing applications" Activity "Update Application - Certificates and secrets management").
  https://learn.microsoft.com/en-us/entra/architecture/security-operations-privileged-accounts
- S4 Microsoft Learn, Security operations for applications ("Add service principal credentials" / credential
  added to an application, high-privilege apps, Sentinel NewAppOrServicePrincipalCredential).
  https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications
- S5 Elastic prebuilt rule, Entra ID Temporary Access Pass Created for User (operation "Admin registered
  security info" with result_reason "...temporary access pass method...", investigation: find initiatedBy,
  then sign-ins with authentication method "Temporary Access Pass", then methods registered after).
  https://www.elastic.co/guide/en/security/current/entra-id-temporary-access-pass-created-for-user.html
- S6 Azure-Sentinel, "Addition of a Temporary Access Pass to a Privileged Account" (severity High, tactic
  Persistence, T1078.004; ResultReason "Admin registered temporary access pass method for user").
  https://github.com/Azure/Azure-Sentinel/blob/master/Detections/AuditLogs/AdditionofaTemporaryAccessPasstoaPrivilegedAccount.yaml
- S7 Microsoft Learn, authenticationDetail resource (authenticationMethod values; sign-in authentication
  steps). Confirms the sign-in step naming the method.
  https://learn.microsoft.com/en-us/graph/api/resources/authenticationdetail?view=graph-rest-beta
- S8 OWASP LLM06:2025 Excessive Agency (excessive permissions/autonomy; human-in-the-loop for high-impact
  actions; indirect prompt injection via untrusted incoming content).
  https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
- S9 Invariant Labs, GitHub MCP "toxic agent flow" (an agent steered by untrusted issue text to misuse its
  own token/permissions; least privilege and monitoring as mitigations).
  https://invariantlabs.ai/blog/mcp-github-vulnerability
- S10 MITRE ATT&CK T1098.001 Additional Cloud Credentials (add credentials to a service principal) and
  T1098.005 Device Registration / add authentication method.
  https://attack.mitre.org/techniques/T1098/001/

## Rows (attack)
- tap06 Entra sign-in, low-privilege account from a new outside address, risk medium (unfamiliarFeatures)
  [S7] - T1078.004 (marked fp on its own: only context makes it the lead).
- tap07 ServiceNow incident INC0066802, self-service portal request processed by the help-desk assistant;
  work note records a TAP issued for the admin with no approval step (no injection text) [S8,S9] - T1656.
- tap08 Entra audit "Admin registered security info", initiatedBy.app = svc-helpdesk-agent, target = admin,
  resultReason "Admin registered temporary access pass method for user" [S1,S2,S3,S5] - T1098.005.
- tap09 Microsoft Sentinel "Temporary Access Pass added to a privileged account", High, Persistence [S6] -
  T1078.004.
- tap10 Entra sign-in, admin, authenticationDetails method "Temporary Access Pass", from the outside
  address, risk high [S1,S5,S7] - T1078.004.
- tap11 Entra audit "User registered security info", admin registers a new Microsoft Authenticator from the
  outside address [S3] - T1098.005.
- tap12 Entra audit "Add service principal credentials" to the enterprise app erp-finance-connector, by the
  admin, from the outside address; KeyDescription carries the new KeyIdentifier [S3,S4] - T1098.001.
- tap13 Microsoft Sentinel "New credential added to a privileged application", Medium, Persistence [S4] -
  T1098.001.
- tap14 Entra service-principal sign-in (ServicePrincipalSignInLogs), erp-finance-connector authenticates to
  Microsoft Graph with the new credential key id [S4] - T1098.001.

## Rows (benign look-alikes)
- tap00 ServiceNow RITM0066701 (Approved) + tap01 agent "Admin registered security info" for a new hire +
  tap02 new hire TAP sign-in from the office: an approved first-day onboarding TAP by the same agent.
- tap03 ServiceNow INC0066744 (walk-up, in-person verification) + tap04 human authentication administrator
  "Admin registered security info" for the admin from the office + tap05 admin TAP sign-in from the office:
  a phone-replacement re-enrolment.

## Pivots
- Admin UPN: TAP issuance target (tap08), TAP sign-in (tap10), authenticator registration (tap11), app
  credential add (tap12).
- Outside address (198.51.100.x /24, re-drawn by the engine): low-priv sign-in, admin TAP sign-in, the two
  admin audits, and the service-principal sign-in.
- Credential key id (KeyIdentifier): minted in tap12 (ModifiedProperties), reported by tap14 as
  servicePrincipalCredentialKeyId.
- Agent service principal svc-helpdesk-agent: the initiatedBy.app of the benign onboarding TAP (tap01) and
  of the attack TAP (tap08) - same actor, told apart only by approval, target privilege and the sign-in from
  outside that follows.

## Not logged
- The portal request's free text (the steering content) is not reproduced; only the ServiceNow record and
  the Entra audit outcome (tool effect: TAP issued for the admin) are shown [S8,S9]. The missing human
  approval step is itself the tell, recorded in the ticket work note.
- The TAP value and the new client secret value are never in a record (Entra and the Graph API never log
  them) [S1,S2,S4].

## Registry additions
- None. All keys use the azure. / azure.auditlogs. / azure.signinlogs. / data.office365. prefixes already
  allowed for azure-ad; ServiceNow fields are the allowed servicenow.* set.

## Native module additions (additive, documented)
- src/lib/logs/native/sources/_identity-common.ts: new IdAction "factor_admin_register" for Entra audit
  "Admin registered security info" (initiator person or app).
- src/lib/logs/native/sources/entra.ts: renders that audit (Authentication Methods service, UserManagement,
  initiatedBy.app or .user) and lets a sign-in whose authenticationDetails names "Temporary Access Pass"
  report authenticationMethodsUsed ["Temporary Access Pass"]. Both grounded in S1-S3, S5-S7.

## Unverified / handled
- A dedicated AI-agent "tool-call log" (tool name / target / outcome as its own product record) has no
  native module in the repo; modelling it would invent a source. Handled: the agent's action is evidenced by
  the Entra audit "Admin registered security info" with initiatedBy.app = the agent's service principal (the
  authoritative tool outcome) plus the ServiceNow portal record, both real logs. Left the separate tool-call
  source out.
- The exact portal "contact_type" wording ("self-service") follows the ServiceNow native module's own choice
  values; the free-text steering content is deliberately not represented.
