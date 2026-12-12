# Evidence ledger: cloud-aws-root-console-takeover (solo)

Kind: cloud / identity (foundation; rocketstack, globallogis, quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 AWS CloudTrail User Guide, AWS Management Console sign-in events (IAM and root examples; root ConsoleLogin, EnableMFADevice and ChangePassword records; root sign-in Region note).
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html
- S2 Amazon GuardDuty, IAM finding types (Discovery, Exfiltration, Policy:IAMUser/RootCredentialUsage: statements, default severities, data sources).
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- S3 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- rct00 ServiceNow change for a root-only task; rct01 root ConsoleLogin with MFAUsed Yes from the office (look-alike).
- rct02 root ConsoleLogin success, MFAUsed No, from one outside address - T1078.004.
- rct03 ChangePassword by the root console session (iam.amazonaws.com) - T1531.
- rct04 EnableMFADevice, requestParameters userName 'AWS ROOT USER' and serialNumber .../mfa/root-account-mfa-device, as the doc example - T1098.005.
- rct05 GuardDuty Policy:IAMUser/RootCredentialUsage, 'An API was invoked using root user sign-in credentials.', Low.
- rct06 ServiceNow incident: the team's root password fails and an unknown MFA device is asked for.

## Pivots
- outside address: rct02-rct05
- root console session: sessionContext.attributes.creationDate = rct02 time on rct03/rct04 (native module change below)

## Not logged
- How the root password was obtained (reuse from another breach) leaves no record in the company's logs.

## Engine change
- src/lib/logs/native/sources/aws_cloudtrail.ts: a Root caller acting in the console now gets console session credentials (access key, sessionContext with empty sessionIssuer and webIdFederationData, creationDate, mfaAuthenticated) and sessionCredentialFromConsole, as the doc's 'Root user, MFA changed' example; an authored creationDate is honoured for IAM users too.

## Unverified
- none beyond the sources above
