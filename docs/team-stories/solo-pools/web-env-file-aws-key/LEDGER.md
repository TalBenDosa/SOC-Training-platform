# Evidence ledger: web-env-file-aws-key (solo)

Kind: web / cloud (foundation; rocketstack, globallogis, quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 AWS CloudTrail User Guide, AWS Management Console sign-in events (IAM and root examples; root ConsoleLogin, EnableMFADevice and ChangePassword records; root sign-in Region note).
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html
- S2 Amazon GuardDuty, IAM finding types (Discovery, Exfiltration, Policy:IAMUser/RootCredentialUsage: statements, default severities, data sources).
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- S3 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.
- Reference: Palo Alto Networks Unit 42, Leaked Environment Variables Allow Large-Scale Extortion Operation in Cloud Environments (2024-08-15): exposed .env files, then GetCallerIdentity, ListUsers, ListBuckets with the leaked key (read before this session's context reset; listed as the story reference).

## Rows
- envk00 GetCallerIdentity by the site's IAM user key from the VPC egress (look-alike: the service's own start-up).
- envk01-03 web access GET /.git/config, /wp-config.php.bak, /config/.env from one address, 404 - T1595.003.
- envk04 GET /.env, 200, 1,184 bytes - T1552.001.
- envk05 GetCallerIdentity, envk06 ListUsers AccessDenied (errorMessage in the IAM not-authorized form), envk07 ListBuckets, all with the same key from the scanner address - T1078.004, T1087.004, T1619.
- envk08 GuardDuty Discovery:IAMUser/AnomalousBehavior (Low), API ListBuckets.

## Pivots
- scanner address: envk01-envk08
- access key AKIAX5HN2QDR8EXAMPLE: envk00 (legit) and envk05-envk08
- time: the 200 on /.env precedes the first outside use

## Not logged
- The contents of the .env file are never logged; the key's appearance in it is inferred from the 200 and the first outside use minutes later.

## Unverified
- The ListUsers errorMessage wording follows the IAM 'is not authorized to perform' form; exact text for this caller not seen in a sample.
