# Evidence ledger: cloud-aws-console-guess-admin (solo)

Attack class: a console password guessed on a legacy IAM user with no MFA, then self-escalation to
administrator, a backdoor IAM user, and S3 data-bucket reads. Defender telemetry only (CloudTrail +
GuardDuty + one ServiceNow change). No exploit, no key value (keys end EXAMPLE), no object content.

## Sources
- S1 AWS CloudTrail, Management Console sign-in event reference (IAM user success without MFA, failure
  "Failed authentication", additionalEventData MFAUsed / LoginTo / MobileVersion, eventType
  AwsConsoleSignIn, responseElements.ConsoleLogin).
  https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html
- S2 AWS IAM, Logging IAM/STS with CloudTrail (IAM events in us-east-1; incorrect username masked as
  HIDDEN_DUE_TO_SECURITY_REASONS; failed ConsoleLogin carries errorMessage, no errorCode; CreateAccessKey /
  CreateUser examples).
  https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
- S3 AWS IAM API reference, CreateLoginProfile (request UserName / Password / PasswordResetRequired;
  responseElements LoginProfile.{userName, createDate, passwordResetRequired}).
  https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateLoginProfile.html
- S4 AWS GuardDuty IAM finding types (Persistence:IAMUser/AnomalousBehavior Medium, CreateAccessKey;
  PrivilegeEscalation:IAMUser/AnomalousBehavior Medium, AttachUserPolicy/AddUserToGroup/PutUserPolicy;
  one-line statements; resource type AccessKey).
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- S5 AWS GuardDuty S3 finding types (Exfiltration:S3/AnomalousBehavior High, data events for S3, GetObject;
  "An IAM entity invoked an S3 API in a suspicious way.").
  https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-s3.html
- S6 Rhino Security Labs, AWS privilege escalation methods (iam:AttachUserPolicy -> AdministratorAccess;
  iam:CreateLoginProfile on another user).
  https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
- S7 MITRE ATT&CK T1110.001 Password Guessing (Credential Access; IaaS/Identity Provider; failed-then-success).
  https://attack.mitre.org/techniques/T1110/001/
- S8 MITRE ATT&CK T1098.003 Additional Cloud Roles and T1098.001 Additional Cloud Credentials
  (AttachUserPolicy; CreateAccessKey/CreateLoginProfile under AN1470).
  https://attack.mitre.org/techniques/T1098/003/ ; https://attack.mitre.org/techniques/T1098/001/

## Rows (attack)
- csa07-09 ConsoleLogin failure (signin.amazonaws.com) IAM user reporting-legacy, errorMessage "Failed
  authentication", MFAUsed No [S1,S2] - T1110.001.
- csa10 ConsoleLogin success, MFAUsed No [S1] - T1078.004.
- csa11 CreateAccessKey for self, console session (ASIA key, responseElements.accessKey.accessKeyId = the
  minted AKIA...EXAMPLE) [S2] - T1098.001; GuardDuty csa12 Persistence:IAMUser/AnomalousBehavior [S4].
- csa13-15 GetCallerIdentity / ListGroupsForUser / ListAttachedUserPolicies (discovery) [S2] - T1069.003.
- csa16 AttachUserPolicy AdministratorAccess to self [S2,S6] - T1098.003; GuardDuty csa17
  PrivilegeEscalation:IAMUser/AnomalousBehavior [S4].
- csa18 CreateUser reporting-ops2; csa19 CreateLoginProfile (responseElements LoginProfile) [S2,S3] -
  T1136.003; csa20 CreateAccessKey for the backdoor user [S2] - T1098.001.
- csa21-22 GetObject data events on the reporting bucket (managementEvent false) [S2] - T1530; GuardDuty
  csa23 Exfiltration:S3/AnomalousBehavior [S5].

## Rows (benign look-alikes)
- csa00/csa01 staff IAM user reports-analyst ConsoleLogin failure then success WITH MFA from the office
  egress (MFAUsed Yes) [S1].
- csa02 ServiceNow change CHG0066120; csa03 CreateUser, csa04 AttachUserPolicy (AmazonS3ReadOnlyAccess),
  csa05 CreateAccessKey, csa06 first run GetCallerIdentity - the Terraform pipeline provisions svc-report-export
  under the change, from inside the VPC. Same operations as the attack, different caller/address/context.

## Pivots
- Minted access key AKIA...EXAMPLE: created in csa11 (responseElements), carried by csa13-csa22
  (userIdentity.accessKeyId) and named by GuardDuty csa12/csa17/csa23 (accessKeyDetails.accessKeyId).
- IAM user reporting-legacy: the failed logins, the success, and every programmatic call.
- Outside addresses (documentation /24): the console-login/IAM address and the S3-read address, each
  consistent across its rows and re-drawn together by the engine.

## Not logged
- The guessed password and the success password are never in a record (AWS never logs them; a failed
  ConsoleLogin carries errorMessage "Failed authentication", no password) [S1,S2]. The story stays
  investigable through the failure/success pattern, MFAUsed No, and the single outside address.
- The backdoor user's new password is not logged (CreateLoginProfile omits Password from the record) [S3].

## Registry additions
- None. All keys use the aws.cloudtrail. / aws.guardduty. prefixes already allowed for aws-cloudtrail.

## Unverified / handled
- GuardDuty has no current finding type for a single console login from an unusual location (only
  UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B, "multiple worldwide successful console logins"). The
  console compromise is therefore shown through CloudTrail rows only; GuardDuty fires on the later
  anomalous API behaviour (persistence, privesc, S3 exfiltration), which the current docs confirm [S4,S5].
  Handled: left the console-login finding out rather than force an ill-fitting type.
