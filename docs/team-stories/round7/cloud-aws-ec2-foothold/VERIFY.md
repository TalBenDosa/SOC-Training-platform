# EC2 instance compromise: verification

Stories: `cloud-aws-ec2-foothold-run-command` (team, core) and `cloud-aws-ec2-foothold-instance-connect` (solo).

## Level 1: each log on its own

Every row has an entry in `evidence.json` (`rows[]`) naming the document that shows the operation and the fields checked. What could not be verified is under `unverified` there and was left out of the rows unless it says otherwise.

| Record | Real and spelled so | Would this source record it | Fields and values |
|---|---|---|---|
| `DescribeInstanceInformation`, `GetCommandInvocation` (SSM) | yes (S1) | management events, read-only | `commandId` and `instanceId` on the poll |
| `SendCommand` (SSM) | yes (S1, S2, S3) | management event | `instanceIds`, `documentName`, `parameters` as `HIDDEN_DUE_TO_SECURITY_REASONS`, `interactive`; the response's `command` block (a verified subset) |
| `SendSSHPublicKey` (EC2 Instance Connect) | yes (S4), source `ec2-instance-connect.amazonaws.com` | management event | `instanceId`, `instanceOSUser`, `sSHPublicKey`; response `requestId`, `success` |
| `AuthorizeSecurityGroupIngress` (EC2) | yes (S5) | management event | `groupId`, `ipPermissions.items[]`; response `_return`, `securityGroupRuleSet` |
| `ListSecrets`, `GetSecretValue` by the instance's role | yes (repo card) | management events | session named after the instance id, `ec2RoleDelivery` 2.0 (S12) |
| GuardDuty `Backdoor:EC2/C&CActivity.B` | current type (S7) | from GuardDuty's own flow stream (S9) | severity 8 (High), resource `Instance`, remote address and port |
| GuardDuty `CredentialAccess:IAMUser/AnomalousBehavior` | current type (S8) | management events | severity 5, `userType` AssumedRole |

## Level 2: the logs as a story (team)

**First sign, and is the look-alike a trap?** Two findings that do not name each other: a High one about an instance, a Medium one about a role. The look-alike is the patch window's `SendCommand` to the same instance, with `parameters` hidden exactly as in the attack row. The document name, the caller and the source address separate them.

**Can every step be proven, do the pivots match?** Yes, asserted on all three companies: the shell document targets one instance; the poll carries the command id that `SendCommand` returned and that instance; the network finding names that instance; the role session that reads secrets is named after that instance, uses one key, and acts after the command from an address that is not the caller's; the credential finding names the session's key.

**Is the order possible?** Yes: command, poll, the instance's outbound connection, then the instance's role acting. The role session's creation time is derived by the module (an instance refreshes its role credentials on its own schedule), always before the session's rows.

**Contradictions.** None found. Regional services (SSM, Secrets Manager, STS) render in each company's home region.

**A step claimed with no row?** The connection itself has no flow row; it is claimed only by the GuardDuty finding. What the document ran is not claimed anywhere.

**What is missing compared with a real investigation.** VPC Flow Logs and host telemetry. A real team would confirm the outbound connection in flow records and look at the instance. Here the finding is the only network evidence, and STORY.md says so. Adding flow rows needs authored VPC flow telemetry in the platform first (an emitter and a registry entry; the native module renders accepted flows only).

**Would the product raise these alerts?** The instance finding is threat-intelligence based: it fires when the remote address is on GuardDuty's list, which the story assumes. The role finding is behavioural; plausible for a web role that never read those secrets, not certain.

## Level 2: the solo twin

The EC2 Instance Connect path: a deploy key opens TCP 22 to the world and pushes its own key; the worker's role then reads a secret. Look-alike: a support engineer's own `SendSSHPublicKey` to the same instance from the office (same shape, another key string, a person's session). The SSH connection is not an API call and has no row.

## Engine behaviour observed (not story defects)

- GuardDuty `service.eventFirstSeen` and `eventLastSeen` equal the finding's own time, `description` is a generic sentence, and for an Identity Center session `accessKeyDetails.principalId` ends with the role name where the session name belongs.
- The team feed re-times the story (order kept, distances not) and replaces authored descriptions with neutral ones.

## Appendix A: where the story is offered, and one line per rendered record on every company

`teamStoryPool` per demo company and difficulty and per Environment of a named organisation, then the team timeline with the story pinned on each company, then the solo twin.

POOL rocketstack: easy=false medium=true hard=false | solo twin in any team pool=false
POOL globallogis: easy=false medium=true hard=false | solo twin in any team pool=false
POOL quantumbank: easy=false medium=true hard=false | solo twin in any team pool=false
NAMED ORG env aws: easy=false medium=true hard=false
NAMED ORG env azure+aws: easy=false medium=true hard=false
NAMED ORG env azure+linux: easy=false medium=false hard=false

TIMELINE rocketstack medium pinned: 139 entries, 12 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ea00__18 |  | ServiceNow | change_request CHG0064141 | | |
| r7ea01__22 | 2026-01-01T08:05:06Z | CloudTrail us-east-1 | SendCommand AWS-RunPatchBaseline | AssumedRole assumed-role/ssm-patch-automation/patch-window-1129 ASIAB5KQ8ND2XEXAMPLE | 172.16.10.40 |
| r7ea02__25 | 2026-01-01T08:05:47Z | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.249 |
| r7ea03__28 | 2026-01-01T08:06:28Z | CloudTrail us-east-1 | DescribeInstanceInformation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.249 |
| r7ea04__32 | 2026-01-01T08:07:07Z | CloudTrail us-east-1 | SendCommand AWS-RunShellScript | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.249 |
| r7ea05__35 | 2026-01-01T08:07:45Z | CloudTrail us-east-1 | GetCommandInvocation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.249 |
| r7ea06__42 | 2026-01-01T08:09:08.813Z | GuardDuty us-east-1 sev 8 | Backdoor:EC2/C&CActivity.B (port 443) | instance i-0b82e4d6a9c1f7350 | 203.0.113.150 |
| r7ea07__46 | 2026-01-01T08:10:01Z | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.247 |
| r7ea08__48 | 2026-01-01T08:10:29Z | CloudTrail us-east-1 | ListSecrets | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.247 |
| r7ea09__51 | 2026-01-01T08:11:11Z | CloudTrail us-east-1 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.247 |
| r7ea10__55 | 2026-01-01T08:12:06Z | CloudTrail us-east-1 | GetSecretValue prod/payments/psp-webhook-signing | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.247 |
| r7ea11__57 | 2026-01-01T08:12:35.090Z | GuardDuty us-east-1 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole web-orders-instance ASIAY7CV4MR3HEXAMPLE | 198.51.100.247 |

TIMELINE globallogis medium pinned: 172 entries, 12 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ea00__20 |  | ServiceNow | change_request CHG0064141 | | |
| r7ea01__24 | 2026-01-01T08:04:52Z | CloudTrail eu-central-1 | SendCommand AWS-RunPatchBaseline | AssumedRole assumed-role/ssm-patch-automation/patch-window-1129 ASIAB5KQ8ND2XEXAMPLE | 10.50.10.40 |
| r7ea02__30 | 2026-01-01T08:05:49Z | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea03__33 | 2026-01-01T08:06:27Z | CloudTrail eu-central-1 | DescribeInstanceInformation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea04__37 | 2026-01-01T08:07:17Z | CloudTrail eu-central-1 | SendCommand AWS-RunShellScript | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea05__40 | 2026-01-01T08:07:55Z | CloudTrail eu-central-1 | GetCommandInvocation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea06__44 | 2026-01-01T08:08:46.836Z | GuardDuty eu-central-1 sev 8 | Backdoor:EC2/C&CActivity.B (port 443) | instance i-0b82e4d6a9c1f7350 | 203.0.113.149 |
| r7ea07__47 | 2026-01-01T08:09:23Z | CloudTrail eu-central-1 | GetCallerIdentity | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.229 |
| r7ea08__51 | 2026-01-01T08:10:10Z | CloudTrail eu-central-1 | ListSecrets | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.229 |
| r7ea09__55 | 2026-01-01T08:10:48Z | CloudTrail eu-central-1 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.229 |
| r7ea10__61 | 2026-01-01T08:12:02Z | CloudTrail eu-central-1 | GetSecretValue prod/payments/psp-webhook-signing | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.229 |
| r7ea11__67 | 2026-01-01T08:13:13.209Z | GuardDuty eu-central-1 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole web-orders-instance ASIAY7CV4MR3HEXAMPLE | 198.51.100.229 |

TIMELINE quantumbank medium pinned: 158 entries, 12 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ea00__20 |  | ServiceNow | change_request CHG0064141 | | |
| r7ea01__28 | 2026-01-01T08:06:20Z | CloudTrail eu-central-2 | SendCommand AWS-RunPatchBaseline | AssumedRole assumed-role/ssm-patch-automation/patch-window-1129 ASIAB5KQ8ND2XEXAMPLE | 10.100.1.40 |
| r7ea02__32 | 2026-01-01T08:07:12Z | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea03__36 | 2026-01-01T08:08:03Z | CloudTrail eu-central-2 | DescribeInstanceInformation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea04__41 | 2026-01-01T08:09:10Z | CloudTrail eu-central-2 | SendCommand AWS-RunShellScript | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea05__47 | 2026-01-01T08:10:14Z | CloudTrail eu-central-2 | GetCommandInvocation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.202 |
| r7ea06__52 | 2026-01-01T08:11:12.289Z | GuardDuty eu-central-2 sev 8 | Backdoor:EC2/C&CActivity.B (port 443) | instance i-0b82e4d6a9c1f7350 | 203.0.113.123 |
| r7ea07__57 | 2026-01-01T08:12:22Z | CloudTrail eu-central-2 | GetCallerIdentity | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.100 |
| r7ea08__61 | 2026-01-01T08:13:19Z | CloudTrail eu-central-2 | ListSecrets | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.100 |
| r7ea09__65 | 2026-01-01T08:14:14Z | CloudTrail eu-central-2 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.100 |
| r7ea10__69 | 2026-01-01T08:15:08Z | CloudTrail eu-central-2 | GetSecretValue prod/payments/psp-webhook-signing | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.100 |
| r7ea11__73 | 2026-01-01T08:16:06.615Z | GuardDuty eu-central-2 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole web-orders-instance ASIAY7CV4MR3HEXAMPLE | 198.51.100.100 |

######## SOLO cloud-aws-ec2-foothold-instance-connect on rocketstack

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7eb00 | 2026-11-22T15:25:00Z | CloudTrail us-east-1 | SendSSHPublicKey | AssumedRole assumed-role/AWSReservedSSO_PlatformSupport_7d03f5b8a2c64e19/j.lee@rocketstack.io ASIAF8WK5TL3ZEXAMPLE | 198.51.100.220 |
| r7eb01 | 2026-11-23T16:25:00Z | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.149 |
| r7eb02 | 2026-11-23T16:25:48Z | CloudTrail us-east-1 | DescribeInstances | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.149 |
| r7eb03 | 2026-11-23T16:28:00Z | CloudTrail us-east-1 | AuthorizeSecurityGroupIngress | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.149 |
| r7eb04 | 2026-11-23T16:29:00Z | CloudTrail us-east-1 | SendSSHPublicKey | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.149 |
| r7eb05 | 2026-11-23T16:32:00Z | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.189 |
| r7eb06 | 2026-11-23T16:32:30Z | CloudTrail us-east-1 | ListBuckets | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.189 |
| r7eb07 | 2026-11-23T16:33:00Z | CloudTrail us-east-1 | ListSecrets | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.189 |
| r7eb08 | 2026-11-23T16:33:30Z | CloudTrail us-east-1 | GetSecretValue prod/reporting/warehouse-reader | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.189 |
| r7eb09 | 2026-11-23T16:35:00.000Z | GuardDuty us-east-1 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole report-worker-instance ASIAM3DR9HQ6KEXAMPLE | 198.51.100.189 |

## Appendix B: the team story as the trainee reads it (rocketstack, story pinned)

Each block is one feed row: the feed's own description, then the native record the row opens to.

```
TIMELINE rocketstack medium pinned: 139 entries, 12 story rows

=== r7ea00__18  +254s  ServiceNow ITSM  severity=informational
description: Ticket CHG0064141 (Implement): Monthly patch window: AWS-RunPatchBaseline on the web-orders and batch instances (Systems Manager)
servicenow/change_request
{
 "result": {
  "sys_id": "86bf33513b1dec31a4bf65b562349cf6",
  "number": "CHG0064141",
  "sys_class_name": "change_request",
  "state": "-1",
  "active": "true",
  "short_description": "Monthly patch window: AWS-RunPatchBaseline on the web-orders and batch instances (Systems Manager)",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/a76ae464cd9e0678b8f3a22d3d627c80",
   "value": "a76ae464cd9e0678b8f3a22d3d627c80"
  },
  "sys_updated_on": "2026-01-01 08:04:13",
  "sys_updated_by": "system",
  "sys_mod_count": "5",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}

=== r7ea01__22  +307s  AWS CloudTrail  severity=medium
description: 172.16.10.40 called SendCommand
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA30D58A1FCA8C33AAC:patch-window-1129",
  "arn": "arn:aws:sts::677005474693:assumed-role/ssm-patch-automation/patch-window-1129",
  "accountId": "677005474693",
  "accessKeyId": "ASIAB5KQ8ND2XEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROA30D58A1FCA8C33AAC",
    "arn": "arn:aws:iam::677005474693:role/ssm-patch-automation",
    "accountId": "677005474693",
    "userName": "ssm-patch-automation"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:47:14Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:05:06Z",
 "eventSource": "ssm.amazonaws.com",
 "eventName": "SendCommand",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.40",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "instanceIds": [
   "i-0b82e4d6a9c1f7350",
   "i-07f3a1c5e9d2b8640"
  ],
  "documentName": "AWS-RunPatchBaseline",
  "parameters": "HIDDEN_DUE_TO_SECURITY_REASONS",
  "interactive": false
 },
 "responseElements": {
  "command": {
   "commandId": "c81f3a27-0e5d-4b92-8d64-3f7a9e21b0c6",
   "documentName": "AWS-RunPatchBaseline",
   "parameters": "HIDDEN_DUE_TO_SECURITY_REASONS",
   "instanceIds": [
    "i-0b82e4d6a9c1f7350",
    "i-07f3a1c5e9d2b8640"
   ],
   "targets": [],
   "status": "Pending",
   "statusDetails": "Pending",
   "interactive": false
  }
 },
 "requestID": "00a6ab0d-cfcb-47aa-8e42-a78428790601",
 "eventID": "5bfe9475-2f35-4f56-ab78-153e575b9adf",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "ssm.us-east-1.amazonaws.com"
 },
 "vpcEndpointId": "vpce-fb8ed96a774b88895",
 "vpcEndpointAccountId": "677005474693"
}

=== r7ea02__25  +347s  AWS CloudTrail  severity=low
description: svc-ops-runbook called GetCallerIdentity
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA565F287ED9991147F",
  "arn": "arn:aws:iam::677005474693:user/svc-ops-runbook",
  "accountId": "677005474693",
  "accessKeyId": "AKIAG6ZP3WL9TEXAMPLE",
  "userName": "svc-ops-runbook"
 },
 "eventTime": "2026-01-01T08:05:47Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.249",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "6ddc47b5-cc11-4d43-93ec-2ea98b31dd4c",
 "eventID": "eceab421-98d8-443b-b23b-8b72e3fe8a4b",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
 }
}

=== r7ea03__28  +389s  AWS CloudTrail  severity=low
description: svc-ops-runbook called DescribeInstanceInformation
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA565F287ED9991147F",
  "arn": "arn:aws:iam::677005474693:user/svc-ops-runbook",
  "accountId": "677005474693",
  "accessKeyId": "AKIAG6ZP3WL9TEXAMPLE",
  "userName": "svc-ops-runbook"
 },
 "eventTime": "2026-01-01T08:06:28Z",
 "eventSource": "ssm.amazonaws.com",
 "eventName": "DescribeInstanceInformation",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.249",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#ssm.describe-instance-information",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "b9c51472-bacb-4390-9f18-3ea7d04dc376",
 "eventID": "2cf779f8-a9af-47fa-91f9-4bbecc44edda",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "ssm.us-east-1.amazonaws.com"
 }
}

=== r7ea04__32  +428s  AWS CloudTrail  severity=medium
description: svc-ops-runbook called SendCommand
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA565F287ED9991147F",
  "arn": "arn:aws:iam::677005474693:user/svc-ops-runbook",
  "accountId": "677005474693",
  "accessKeyId": "AKIAG6ZP3WL9TEXAMPLE",
  "userName": "svc-ops-runbook"
 },
 "eventTime": "2026-01-01T08:07:07Z",
 "eventSource": "ssm.amazonaws.com",
 "eventName": "SendCommand",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.249",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#ssm.send-command",
 "requestParameters": {
  "instanceIds": [
   "i-0b82e4d6a9c1f7350"
  ],
  "documentName": "AWS-RunShellScript",
  "parameters": "HIDDEN_DUE_TO_SECURITY_REASONS",
  "interactive": false
 },
 "responseElements": {
  "command": {
   "commandId": "5d2c8e10-7b41-4f6a-9c3e-a1f0b2d47c95",
   "documentName": "AWS-RunShellScript",
   "parameters": "HIDDEN_DUE_TO_SECURITY_REASONS",
   "instanceIds": [
    "i-0b82e4d6a9c1f7350"
   ],
   "targets": [],
   "status": "Pending",
   "statusDetails": "Pending",
   "interactive": false
  }
 },
 "requestID": "c4991f32-9abb-4bee-bdc1-a021d6ac43f0",
 "eventID": "d41a32e4-f6f5-47f2-85a0-55322b4592e1",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "ssm.us-east-1.amazonaws.com"
 }
}

=== r7ea05__35  +466s  AWS CloudTrail  severity=low
description: svc-ops-runbook called GetCommandInvocation
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA565F287ED9991147F",
  "arn": "arn:aws:iam::677005474693:user/svc-ops-runbook",
  "accountId": "677005474693",
  "accessKeyId": "AKIAG6ZP3WL9TEXAMPLE",
  "userName": "svc-ops-runbook"
 },
 "eventTime": "2026-01-01T08:07:45Z",
 "eventSource": "ssm.amazonaws.com",
 "eventName": "GetCommandInvocation",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.249",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#ssm.get-command-invocation",
 "requestParameters": {
  "commandId": "5d2c8e10-7b41-4f6a-9c3e-a1f0b2d47c95",
  "instanceId": "i-0b82e4d6a9c1f7350"
 },
 "responseElements": null,
 "requestID": "0263e4b2-974f-4a5e-a91c-7e0db8e9a2be",
 "eventID": "bc53be8e-5504-4045-a3b5-6e6f4e186cc5",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "ssm.us-east-1.amazonaws.com"
 }
}

=== r7ea06__42  +549s  AWS GuardDuty  severity=high
description: Alert: Backdoor:EC2/C&CActivity.B
aws_guardduty/Finding
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "1fad2c93deec184cbe28d8c68eb6bc82",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/1fad2c93deec184cbe28d8c68eb6bc82",
 "type": "Backdoor:EC2/C&CActivity.B",
 "resource": {
  "resourceType": "Instance",
  "instanceDetails": {
   "instanceId": "i-0b82e4d6a9c1f7350",
   "instanceType": "t3.large",
   "launchTime": "2026-01-01T08:09:08.813Z",
   "iamInstanceProfile": {
    "arn": "arn:aws:iam::677005474693:instance-profile/ec2-profile",
    "id": "AIPA3692C3B257F81BCBC"
   },
   "networkInterfaces": [
    {
     "privateIpAddress": "10.0.3.47",
     "publicIp": "203.0.113.150",
     "subnetId": "subnet-5288f9d5d513e8568",
     "vpcId": "vpc-b7039188f74a2b818"
    }
   ],
   "instanceState": "running",
   "availabilityZone": "us-east-1a",
   "imageId": "ami-79704f36516065ab0"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "NETWORK_CONNECTION",
   "networkConnectionAction": {
    "connectionDirection": "OUTBOUND",
    "protocol": "TCP",
    "blocked": false,
    "remotePortDetails": {
     "port": 443,
     "portName": "HTTPS"
    },
    "localIpDetails": {
     "ipAddressV4": "10.0.3.47"
    },
    "remoteIpDetails": {
     "ipAddressV4": "203.0.113.150",
     "organization": {
      "asn": "9009",
      "asnOrg": "M247 EUROPE SRL",
      "isp": "m247 ltd",
      "org": "m247 ltd"
     },
     "country": {
      "countryName": "Romania",
      "countryCode": "RO"
     },
     "city": {
      "cityName": "Bucharest"
     },
     "geoLocation": {
      "lat": 50.11,
      "lon": 8.68
     }
    }
   }
  },
  "resourceRole": "ACTOR",
  "additionalInfo": {},
  "evidence": null,
  "eventFirstSeen": "2026-01-01T08:09:08.813Z",
  "eventLastSeen": "2026-01-01T08:09:08.813Z",
  "archived": false,
  "count": 1
 },
 "severity": 8,
 "createdAt": "2026-01-01T08:09:08.813Z",
 "updatedAt": "2026-01-01T08:09:08.813Z",
 "title": "An EC2 instance is querying an IP that is associated with a known command and control server.",
 "description": "An EC2 instance in your AWS environment is involved in activity GuardDuty classifies as Backdoor (c&cactivity b)."
}

=== r7ea07__46  +602s  AWS CloudTrail  severity=low
description: 198.51.100.247 called GetCallerIdentity
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROACA373A3661A381421:i-0b82e4d6a9c1f7350",
  "arn": "arn:aws:sts::677005474693:assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350",
  "accountId": "677005474693",
  "accessKeyId": "ASIAY7CV4MR3HEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROACA373A3661A381421",
    "arn": "arn:aws:iam::677005474693:role/web-orders-instance",
    "accountId": "677005474693",
    "userName": "web-orders-instance"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:51Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:10:01Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.247",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "1d1c5174-3be8-4dbf-b394-65f59d1aea7a",
 "eventID": "1620c7a6-dd7f-4d3d-8a47-3f8806800ab8",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
 }
}

=== r7ea08__48  +629s  AWS CloudTrail  severity=medium
description: 198.51.100.247 called ListSecrets
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROACA373A3661A381421:i-0b82e4d6a9c1f7350",
  "arn": "arn:aws:sts::677005474693:assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350",
  "accountId": "677005474693",
  "accessKeyId": "ASIAY7CV4MR3HEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROACA373A3661A381421",
    "arn": "arn:aws:iam::677005474693:role/web-orders-instance",
    "accountId": "677005474693",
    "userName": "web-orders-instance"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:51Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:10:29Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "ListSecrets",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.247",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#secretsmanager.list-secrets",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "760fbfde-2de3-4fa3-8459-b9867c7bce61",
 "eventID": "8639b829-bdd3-4dee-9d97-15c637751391",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "secretsmanager.us-east-1.amazonaws.com"
 }
}

=== r7ea09__51  +671s  AWS CloudTrail  severity=high
description: 198.51.100.247 called GetSecretValue
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROACA373A3661A381421:i-0b82e4d6a9c1f7350",
  "arn": "arn:aws:sts::677005474693:assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350",
  "accountId": "677005474693",
  "accessKeyId": "ASIAY7CV4MR3HEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROACA373A3661A381421",
    "arn": "arn:aws:iam::677005474693:role/web-orders-instance",
    "accountId": "677005474693",
    "userName": "web-orders-instance"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:51Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:11:11Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.247",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#secretsmanager.get-secret-value",
 "requestParameters": {
  "secretId": "prod/orders/db-credentials"
 },
 "responseElements": null,
 "requestID": "a17c69b9-d5b5-47a7-8d09-d87854bfe9cb",
 "eventID": "db52bcf5-1de6-4150-be61-7dc0d59d67aa",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "secretsmanager.us-east-1.amazonaws.com"
 }
}

=== r7ea10__55  +726s  AWS CloudTrail  severity=high
description: 198.51.100.247 called GetSecretValue
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROACA373A3661A381421:i-0b82e4d6a9c1f7350",
  "arn": "arn:aws:sts::677005474693:assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350",
  "accountId": "677005474693",
  "accessKeyId": "ASIAY7CV4MR3HEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROACA373A3661A381421",
    "arn": "arn:aws:iam::677005474693:role/web-orders-instance",
    "accountId": "677005474693",
    "userName": "web-orders-instance"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:51Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:12:06Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.247",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#secretsmanager.get-secret-value",
 "requestParameters": {
  "secretId": "prod/payments/psp-webhook-signing"
 },
 "responseElements": null,
 "requestID": "3f691e0d-ad3f-4273-b50a-6d91904f17ec",
 "eventID": "16364c78-b323-46a9-a022-9a7f580f4d4b",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "secretsmanager.us-east-1.amazonaws.com"
 }
}

=== r7ea11__57  +755s  AWS GuardDuty  severity=medium
description: Alert: CredentialAccess:IAMUser/AnomalousBehavior
aws_guardduty/Finding
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "6dc2dd2b52291ba5a1434adee2bbe248",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/6dc2dd2b52291ba5a1434adee2bbe248",
 "type": "CredentialAccess:IAMUser/AnomalousBehavior",
 "resource": {
  "resourceType": "AccessKey",
  "accessKeyDetails": {
   "accessKeyId": "ASIAY7CV4MR3HEXAMPLE",
   "principalId": "AROACA373A3661A381421:web-orders-instance",
   "userType": "AssumedRole",
   "userName": "web-orders-instance"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "GetSecretValue",
    "serviceName": "secretsmanager.amazonaws.com",
    "callerType": "Remote IP",
    "remoteIpDetails": {
     "ipAddressV4": "198.51.100.247"
    }
   }
  },
  "resourceRole": "TARGET",
  "additionalInfo": {},
  "evidence": null,
  "eventFirstSeen": "2026-01-01T08:12:35.090Z",
  "eventLastSeen": "2026-01-01T08:12:35.090Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:12:35.090Z",
 "updatedAt": "2026-01-01T08:12:35.090Z",
 "title": "An API used to gain access to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as CredentialAccess (anomalous behavior)."
}
```
