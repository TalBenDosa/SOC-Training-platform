# Evidence ledger: okta-helpdesk-reset-super-admin (solo)

Kind: identity (advanced; rocketstack, quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Okta Security, Cross-Tenant Impersonation: Prevention and Detection (2023-08-31: service desk social engineering, reset of all factors on privileged users, Super Administrator abuse).
  https://sec.okta.com/articles/2023/08/cross-tenant-impersonation-prevention-and-detection/
- S2 Okta Support, System Log queries for attempted account takeover (auth_via_mfa FAILURE, user.mfa.factor.reset_all, user.mfa.factor.activate, user.account.privilege.grant, system.api_token.create).
  https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover
- S3 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- ohr00-02 verified new-phone reset: ticket with manager callback, reset_all by the desk, enrollment from the office (look-alike).
- ohr03 ticket: an administrator's factors reset on employee ID and manager name; ohr04 user.mfa.factor.reset_all by the desk - T1098.
- ohr05 policy CHALLENGE from an outside address; ohr06 user.mfa.factor.activate from it - T1098.005; ohr07 session start.
- ohr08 user.account.privilege.grant Super Administrator to a second account - T1098.003; ohr09 system.api_token.create - T1098.001.

## Pivots
- the administrator: ohr03-ohr09
- outside address and session: ohr05-ohr09
- the desk agent: ohr01, ohr04

## Not logged
- The phone call itself: only the ticket the desk wrote.

## Unverified
- system.idp.lifecycle.create (the article's inbound-IdP step) is left out: the Okta native module does not render it.
