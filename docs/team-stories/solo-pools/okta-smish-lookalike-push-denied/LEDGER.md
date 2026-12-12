# Evidence ledger: okta-smish-lookalike-push-denied (solo)

Kind: identity / phishing (foundation; rocketstack, quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Okta Support, System Log queries for attempted account takeover (auth_via_mfa FAILURE, user.mfa.factor.reset_all, user.mfa.factor.activate, user.account.privilege.grant, system.api_token.create).
  https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover
- S2 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.
- Reference: CISA and FBI advisory AA23-320A, Scattered Spider: SMS phishing to employees, lookalike domains of the form targetsname-sso / targetsname-okta, MFA push requests (read before this session's context reset).

## Rows
- osm00-02 the employee's own office sign-in: policy CHALLENGE, push sent, push approved (look-alike).
- osm03 policy CHALLENGE from a hosting address (password accepted) - T1078; osm04/06 push sent; osm05/07 auth_via_mfa FAILURE, OV_RESPONSE_DENY - T1621.
- osm08 ServiceNow incident from the employee naming the text message and the lookalike domain.

## Pivots
- Okta externalSessionId of the outside sign-in: osm03-osm07
- outside address: osm03-osm07
- the employee: every row

## Not logged
- The SMS and the lookalike page are on the phone and the attacker's server: no company record. The only trace is Okta's and the employee's report.

## Unverified
- none beyond the sources above
