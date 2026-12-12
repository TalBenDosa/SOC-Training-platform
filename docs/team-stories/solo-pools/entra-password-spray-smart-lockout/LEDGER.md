# Evidence ledger: entra-password-spray-smart-lockout (solo)

Kind: identity (foundation; nexacorp, medcore, globallogis). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Learn, Password spray investigation playbook (one IP many accounts; successful password but failed MFA; 50074 MFA required; Smart Lockout and risky IP).
  https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray
- S2 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- eps00/eps01 the targeted account's owner: 50126 then success with MFA from the office on a compliant device (look-alike).
- eps02-eps11 50126 for nine accounts from one address, one User-Agent - T1110.003.
- eps12 50053 Smart Lockout on one account.
- eps13 50074 on the guessed account (password accepted, MFA required) - the playbook's 'successful password but failed MFA'.
- eps14 Sentinel analytic (customer rule): nine accounts failed, one passed the password from the same address.

## Pivots
- sprayer address: eps02-eps14
- the guessed account: eps00, eps01, eps13, eps14

## Not logged
- No sign-in success from the sprayer: the account is password-compromised, not account-compromised.

## Unverified
- The Sentinel analytic name is a customer-defined rule name, not a built-in template name.
