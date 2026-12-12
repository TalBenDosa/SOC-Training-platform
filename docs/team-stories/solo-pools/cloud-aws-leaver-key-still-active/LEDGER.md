# Evidence ledger: cloud-aws-leaver-key-still-active (solo)

Kind: cloud / insider (foundation; rocketstack, globallogis, quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 AWS IAM User Guide, Find unused AWS credentials (remove or deactivate the keys of users who leave).
  https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_finding-unused.html
- S2 AWS CloudTrail User Guide, AWS Management Console sign-in events (IAM and root examples; root ConsoleLogin, EnableMFADevice and ChangePassword records; root sign-in Region note).
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html
- S3 Amazon GuardDuty, IAM finding types (Discovery, Exfiltration, Policy:IAMUser/RootCredentialUsage: statements, default severities, data sources).
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- S4 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- lvk00 ServiceNow sc_req_item leaver request, closed: lists sign-on, VPN and laptop, no cloud credential (look-alike context).
- lvk01/lvk02 GetCallerIdentity and ListBuckets by a current engineer's IAM user key from the office egress (look-alike).
- lvk03 GetCallerIdentity, lvk04 ListBuckets by the leaver's IAM user key from one outside address - T1078.004, T1619.
- lvk05 GuardDuty Discovery:IAMUser/AnomalousBehavior, severity 2 (Low, the page's default), API ListBuckets, same key.
- lvk06 ListObjectsV2 and lvk07-09 GetObject on the analytics export bucket, data events (managementEvent false) - T1619, T1530.

## Pivots
- access key AKIAQ7MD3RLW5EXAMPLE: lvk03-lvk09 and GuardDuty lvk05
- IAM user / person d.moreau: the leaver ticket and every attack row
- one outside address: lvk03-lvk09 and lvk05

## Not logged
- S3 data events are off by default: the story states they are on for this bucket; without them only the management rows and the finding remain.

## Unverified
- GuardDuty raising Discovery on this exact pattern is the model's choice (ML); kept as one Low finding.
