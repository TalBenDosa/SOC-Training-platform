# Evidence ledger: cloud-aws-rds-snapshot-shared-out (solo)

Kind: cloud (advanced; rocketstack, quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Amazon RDS API Reference, ModifyDBSnapshotAttribute (AttributeName restore, ValuesToAdd account ids, 'all' = public).
  https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBSnapshotAttribute.html
- S2 Amazon RDS User Guide, Monitoring Amazon RDS API calls in AWS CloudTrail (eventSource rds.amazonaws.com; requestParameters casing dBInstanceIdentifier).
  https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html
- S3 Amazon GuardDuty, IAM finding types (Discovery, Exfiltration, Policy:IAMUser/RootCredentialUsage: statements, default severities, data sources).
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- S4 MITRE ATT&CK T1537 Transfer Data to Cloud Account (snapshot sharing to another account).
  https://attack.mitre.org/techniques/T1537/
- S5 Okta Support, System Log queries for attempted account takeover (auth_via_mfa FAILURE, user.mfa.factor.reset_all, user.mfa.factor.activate, user.account.privilege.grant, system.api_token.create).
  https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover
- S6 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- rds00 standing change; rds01 CreateDBSnapshot and rds02 ModifyDBSnapshotAttribute (restore, the company's DR account) by the DR role session (look-alike).
- rds03 policy CHALLENGE, rds04/06/08 push sent, rds05/07 push rejected, rds09 approved, rds10 session start, all one outside address and one externalSessionId - T1621, T1078.
- rds11 user.authentication.sso to the Amazon Web Services app.
- rds12 DescribeDBInstances, rds13 CreateDBSnapshot, rds14 ModifyDBSnapshotAttribute restore + account 111122223333 (AWS documentation example account) by the federated DBA role session - T1580, T1537.
- rds15 GuardDuty Exfiltration:IAMUser/AnomalousBehavior, High (the page names snapshot APIs in this class).

## Pivots
- snapshot id prod-customers-db-manual-1125: rds13 -> rds14
- role session key ASIAV3RL7KD2PEXAMPLE: rds12-rds15
- outside address and Okta session id: rds03-rds15

## Not logged
- The SAML assertion exchange (AssumeRoleWithSAML) is left out: the federation row shape for an Okta-federated role was not verified this run; the role session itself carries creationDate = the SSO time.

## Unverified
- requestParameters keys dBSnapshotIdentifier / attributeName / valuesToAdd follow the lower-camel rule shown by the RDS CloudTrail example (dBInstanceIdentifier); not seen in a ModifyDBSnapshotAttribute sample.
- responseElements left out for both RDS calls (shape not seen).
