# Evidence ledger: credential-phish-mfa-denied (solo)

Kind: phishing / identity (foundation; nexacorp, medcore, globallogis). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Learn, Password spray investigation playbook (one IP many accounts; successful password but failed MFA; 50074 MFA required; Smart Lockout and risky IP).
  https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray
- S2 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- cph00/cph01 the external auditor's real share mail and its click, no sign-in after (look-alike).
- cph02 lure delivered (T1566.002); cph03 click (T1204.001); cph04 firewall URL log GET to the newly registered domain; cph05 POST to /verify (T1056.003).
- cph06/cph07 Entra sign-in from an outside address, password accepted, MFA failed 500121 - T1078.
- cph08 ServiceNow incident from the employee.

## Pivots
- lure domain docs-share-portal.example: cph02-cph05
- the employee: every row
- outside address: cph06, cph07

## Not logged
- The attacker's page receiving the password: only the POST from the desk is seen.

## Unverified
- Firewall URL category label 'newly-registered-domain' is the PAN-OS category name used elsewhere in the catalog.
