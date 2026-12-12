# Evidence ledger: okta-password-spray-one-hit (solo)

Kind: identity (foundation; rocketstack, quantumbank) - same family as entra-password-spray-smart-lockout. Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Learn, Password spray investigation playbook (one IP many accounts; successful password but failed MFA; 50074 MFA required; Smart Lockout and risky IP).
  https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray
- S2 Okta Support, System Log queries for attempted account takeover (auth_via_mfa FAILURE, user.mfa.factor.reset_all, user.mfa.factor.activate, user.account.privilege.grant, system.api_token.create).
  https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover
- S3 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- ops00 INVALID_CREDENTIALS, ops01 policy CHALLENGE, ops02 push approved: the guessed account's owner at the office (look-alike).
- ops10-19 (nine rows) user.session.start FAILURE INVALID_CREDENTIALS for nine accounts from one address, one browser string - T1110.003.
- ops30 policy CHALLENGE for the one account whose password was right; ops31 push sent; ops32 push rejected by its owner (auth_via_mfa FAILURE).

## Pivots
- sprayer address: ops10-ops32
- the guessed account: ops00-ops02, ops30-ops32

## Not logged
- No session starts from the sprayer: a password compromise, not an account compromise. Okta ThreatInsight is not shown (not every tenant runs it in a logging mode).

## Unverified
- none beyond the sources above
