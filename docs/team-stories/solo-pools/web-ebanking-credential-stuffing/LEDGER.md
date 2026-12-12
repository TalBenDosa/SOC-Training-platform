# Evidence ledger: web-ebanking-credential-stuffing (solo)

Kind: web / fraud (advanced; quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 OWASP Automated Threats to Web Applications, OAT-008 Credential Stuffing (mass log-in attempts to verify stolen username/password pairs).
  https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-008_Credential_Stuffing
- S2 MITRE ATT&CK T1110.004 Credential Stuffing (rapid login failures across users).
  https://attack.mitre.org/techniques/T1110/004/
- S3 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- ebs00 GET /login, ebs01-03 POST login 401, 401, 200 with the login page as referrer, ebs04 account summary (a customer, look-alike).
- ebs10-25 sixteen POST /api/v1/auth/login from four addresses, one browser string, no referrer: fourteen 401, two 200 - T1110.004.
- ebs30 account summary, ebs31 POST /api/v1/payees 201, ebs32 POST /api/v1/transfers 202 from one address that passed - T1657.
- ebs33 WAF rate rule ebanking-login-rate blocks another address; ebs34 ServiceNow incident from Customer Care.

## Pivots
- the address that passed: ebs15/ebs21 -> ebs30-ebs32
- browser string and missing referrer across the four addresses
- endpoint path

## Not logged
- The usernames tried are not in an nginx access log; the account is named only by the customer's call.

## Unverified
- The 401 / 201 / 202 statuses are this application's API conventions, not a standard.
