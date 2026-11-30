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

- A GuardDuty finding's `description` is the native module's generic sentence. Since 2026-11-29 `service.eventFirstSeen` and `eventLastSeen` are the time of the call the finding describes (`createdAt` is later) and `accessKeyDetails.principalId` of a role session ends with the session name, as in the CloudTrail record. A finding with no single call behind it in the trail (GuardDuty seeing what the stopped trail does not) carries an authored activity time shortly before it.
- The team feed re-times the story (order kept, distances not) and replaces authored descriptions with neutral ones.

## Row added 2026-11-30 (tell check)

The tell check (src/lib/qa/teamStoryTells.test.ts) found the intruder's `GetSecretValue` rows at high with no benign
row of the same call at that level in the story (the company's own feed shows the call as informational). Added
r7ea12, level 1: `GetSecretValue` as the repository card's sample C1 has it (request `secretId`, response null,
read-only), by a session of the instance's role (`ec2RoleDelivery` 2.0) with an earlier session key, the
application's SDK as client, from the instance's address. Level 2: it comes after the patch reboot and before the
runbook key appears; the intruder's session has another key, another client, lists first and reads one secret more.
The round test asserts each of these. Both findings that name the instance's address now give Amazon as its network,
in the company's Region (it used to read as the head office's carrier).

Not fixed here, listed: the patch change's window closes a few seconds after the last look-alike row, for the
reason STORY.md of the IAM family explains (section 3, change windows).

## Appendix A: where the story is offered, and one line per rendered record on every company

Refreshed 2026-11-30. `teamStoryPool` per demo company and difficulty and per Environment of a named organisation;
then the team timeline with the story pinned on each company (seed `verify-cloud-aws-ec2-foothold-run-command`), one line per story row as the
native record reads; then the solo twin on rocketstack with its authored times. Times are the session's (T+minutes:seconds from the start of the shift).

```
POOL rocketstack easy: in pool = false; solo in pool = false
POOL rocketstack medium: in pool = true; solo in pool = false
POOL rocketstack hard: in pool = false; solo in pool = false
POOL globallogis easy: in pool = false; solo in pool = false
POOL globallogis medium: in pool = true; solo in pool = false
POOL globallogis hard: in pool = false; solo in pool = false
POOL quantumbank easy: in pool = false; solo in pool = false
POOL quantumbank medium: in pool = true; solo in pool = false
POOL quantumbank hard: in pool = false; solo in pool = false
NAMED ORG env aws medium: in pool = true
NAMED ORG env aws hard: in pool = false
NAMED ORG env azure+aws medium: in pool = true
NAMED ORG env azure+aws hard: in pool = false
NAMED ORG env azure+linux medium: in pool = false
NAMED ORG env azure+linux hard: in pool = false
```

TIMELINE rocketstack medium pinned: 112 feed rows, 13 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ea00 | T+2:48 | ServiceNow | change_request CHG0064141: Monthly patch window, web and batch; window 2026-01-01 07:52:48 to 2026-01-01 08:03:34 |  | |
| r7ea01 | T+3:18 | CloudTrail us-east-1 | SendCommand AWS-RunPatchBaseline | AssumedRole assumed-role/ssm-patch-automation/patch-window-1129 ASIAB5KQ8ND2XEXAMPLE | 172.16.10.40 |
| r7ea12 | T+3:31 | CloudTrail us-east-1 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAN4XD7PK2JEXAMPLE | 198.51.100.63 |
| r7ea02 | T+4:26 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.184 |
| r7ea03 | T+4:39 | CloudTrail us-east-1 | DescribeInstanceInformation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.184 |
| r7ea04 | T+5:17 | CloudTrail us-east-1 | SendCommand AWS-RunShellScript | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.184 |
| r7ea05 | T+5:45 | CloudTrail us-east-1 | GetCommandInvocation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.184 |
| r7ea06 | T+5:59 | GuardDuty us-east-1 sev 8 | Backdoor:EC2/C&CActivity.B | instance i-0b82e4d6a9c1f7350 | 203.0.113.122 (M247 EUROPE SRL, Bucharest, Romania) |
| r7ea07 | T+6:28 | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea08 | T+6:40 | CloudTrail us-east-1 | ListSecrets | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea09 | T+7:08 | CloudTrail us-east-1 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea10 | T+7:24 | CloudTrail us-east-1 | GetSecretValue prod/payments/psp-webhook-signing | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea11 | T+8:03 | GuardDuty us-east-1 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole web-orders-instance ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 (AMAZON-02, Ashburn, United States) |

TIMELINE globallogis medium pinned: 135 feed rows, 13 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ea00 | T+3:27 | ServiceNow | change_request CHG0064141: Monthly patch window, web and batch; window 2026-01-01 07:53:26 to 2026-01-01 08:04:39 |  | |
| r7ea01 | T+4:10 | CloudTrail eu-central-1 | SendCommand AWS-RunPatchBaseline | AssumedRole assumed-role/ssm-patch-automation/patch-window-1129 ASIAB5KQ8ND2XEXAMPLE | 10.50.10.40 |
| r7ea12 | T+4:36 | CloudTrail eu-central-1 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAN4XD7PK2JEXAMPLE | 198.51.100.63 |
| r7ea02 | T+5:27 | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.144 |
| r7ea03 | T+6:39 | CloudTrail eu-central-1 | DescribeInstanceInformation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.144 |
| r7ea04 | T+8:11 | CloudTrail eu-central-1 | SendCommand AWS-RunShellScript | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.144 |
| r7ea05 | T+9:07 | CloudTrail eu-central-1 | GetCommandInvocation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.144 |
| r7ea06 | T+9:50 | GuardDuty eu-central-1 sev 8 | Backdoor:EC2/C&CActivity.B | instance i-0b82e4d6a9c1f7350 | 203.0.113.123 (M247 EUROPE SRL, Bucharest, Romania) |
| r7ea07 | T+10:32 | CloudTrail eu-central-1 | GetCallerIdentity | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea08 | T+11:12 | CloudTrail eu-central-1 | ListSecrets | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea09 | T+11:57 | CloudTrail eu-central-1 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea10 | T+12:26 | CloudTrail eu-central-1 | GetSecretValue prod/payments/psp-webhook-signing | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea11 | T+13:07 | GuardDuty eu-central-1 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole web-orders-instance ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 (AMAZON-02, Frankfurt am Main, Germany) |

TIMELINE quantumbank medium pinned: 144 feed rows, 13 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ea00 | T+3:43 | ServiceNow | change_request CHG0064141: Monthly patch window, web and batch; window 2026-01-01 07:53:43 to 2026-01-01 08:05:10 |  | |
| r7ea01 | T+4:22 | CloudTrail eu-central-2 | SendCommand AWS-RunPatchBaseline | AssumedRole assumed-role/ssm-patch-automation/patch-window-1129 ASIAB5KQ8ND2XEXAMPLE | 10.100.1.40 |
| r7ea12 | T+5:04 | CloudTrail eu-central-2 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAN4XD7PK2JEXAMPLE | 198.51.100.63 |
| r7ea02 | T+6:43 | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.219 |
| r7ea03 | T+7:10 | CloudTrail eu-central-2 | DescribeInstanceInformation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.219 |
| r7ea04 | T+8:05 | CloudTrail eu-central-2 | SendCommand AWS-RunShellScript | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.219 |
| r7ea05 | T+8:44 | CloudTrail eu-central-2 | GetCommandInvocation | IAMUser user/svc-ops-runbook AKIAG6ZP3WL9TEXAMPLE | 192.0.2.219 |
| r7ea06 | T+9:12 | GuardDuty eu-central-2 sev 8 | Backdoor:EC2/C&CActivity.B | instance i-0b82e4d6a9c1f7350 | 203.0.113.127 (M247 EUROPE SRL, Bucharest, Romania) |
| r7ea07 | T+9:54 | CloudTrail eu-central-2 | GetCallerIdentity | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea08 | T+10:23 | CloudTrail eu-central-2 | ListSecrets | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea09 | T+11:04 | CloudTrail eu-central-2 | GetSecretValue prod/orders/db-credentials | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea10 | T+11:57 | CloudTrail eu-central-2 | GetSecretValue prod/payments/psp-webhook-signing | AssumedRole assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350 ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 |
| r7ea11 | T+12:55 | GuardDuty eu-central-2 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole web-orders-instance ASIAY7CV4MR3HEXAMPLE | 198.51.100.63 (AMAZON-02, Zurich, Switzerland) |

SOLO cloud-aws-ec2-foothold-instance-connect on rocketstack

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7eb00 | 2026-11-22 15:25:00 | CloudTrail us-east-1 | SendSSHPublicKey | AssumedRole assumed-role/AWSReservedSSO_PlatformSupport_7d03f5b8a2c64e19/j.lee@rocketstack.io ASIAF8WK5TL3ZEXAMPLE | 198.51.100.220 |
| r7eb01 | 2026-11-23 16:25:00 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.146 |
| r7eb02 | 2026-11-23 16:25:48 | CloudTrail us-east-1 | DescribeInstances | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.146 |
| r7eb03 | 2026-11-23 16:28:00 | CloudTrail us-east-1 | AuthorizeSecurityGroupIngress | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.146 |
| r7eb04 | 2026-11-23 16:29:00 | CloudTrail us-east-1 | SendSSHPublicKey | IAMUser user/svc-deploy-agent AKIAU2XN6QB8DEXAMPLE | 192.0.2.146 |
| r7eb05 | 2026-11-23 16:32:00 | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.108 |
| r7eb06 | 2026-11-23 16:32:30 | CloudTrail us-east-1 | ListBuckets | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.108 |
| r7eb07 | 2026-11-23 16:33:00 | CloudTrail us-east-1 | ListSecrets | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.108 |
| r7eb08 | 2026-11-23 16:33:30 | CloudTrail us-east-1 | GetSecretValue prod/reporting/warehouse-reader | AssumedRole assumed-role/report-worker-instance/i-0d15c7a3f8e6b2940 ASIAM3DR9HQ6KEXAMPLE | 198.51.100.108 |
| r7eb09 | 2026-11-23 16:35:00 | GuardDuty us-east-1 sev 5 | CredentialAccess:IAMUser/AnomalousBehavior (GetSecretValue) | AssumedRole report-worker-instance ASIAM3DR9HQ6KEXAMPLE | 198.51.100.108 (AMAZON-02, Ashburn, United States) |

## Appendix B: the team story as the trainee reads it (rocketstack, story pinned)

Refreshed 2026-11-30 after the third QA round of the pass-role story: no row carries a console location block (the
place of an outside address is in the GuardDuty finding only), and a look-alike row was added where an operation had
an attack row and no benign row of the same severity. Each block is one feed row of the story: its id, its place and
time in the feed, the product, the severity shown, the expected verdict and technique, the feed's own line, the
console fields, then the native record the row opens to.

### r7ea00 · row 13 · T+2:48 · ServiceNow ITSM · informational · benign 

Feed line: Ticket CHG0064141 (Implement): Monthly patch window, web and batch

Console fields: `{"user_email":"a.kim@rocketstack.io"}`

```json
{
 "result": {
  "sys_id": "86bf33513b1dec31a4bf65b562349cf6",
  "number": "CHG0064141",
  "sys_class_name": "change_request",
  "state": "-1",
  "active": "true",
  "short_description": "Monthly patch window, web and batch",
  "description": "Monthly operating system patching of the web-orders and batch instances with the Systems Manager document AWS-RunPatchBaseline (operation Install), started by the patch automation. Instances reboot one at a time behind the load balancer. Back-out: roll the instance back to the pre-patch image.",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "approval": "approved",
  "assignment_group": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user_group/43994d027c64b56cc5d9afad7e980c55",
   "value": "43994d027c64b56cc5d9afad7e980c55"
  },
  "type": "standard",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/e0fd9528f66d99bdb1a697b965d522e8",
   "value": "e0fd9528f66d99bdb1a697b965d522e8"
  },
  "start_date": "2026-01-01 07:52:48",
  "end_date": "2026-01-01 08:03:34",
  "opened_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/e0fd9528f66d99bdb1a697b965d522e8",
   "value": "e0fd9528f66d99bdb1a697b965d522e8"
  },
  "opened_at": "2025-12-30 08:02:48",
  "sys_created_on": "2025-12-30 08:02:48",
  "sys_created_by": "a.kim",
  "sys_updated_on": "2026-01-01 08:02:48",
  "sys_updated_by": "a.kim",
  "sys_mod_count": "5",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}
```

### r7ea01 · row 15 · T+3:18 · AWS CloudTrail · medium · benign 

Feed line: ssm-patch-automation (patch-window-1129) called SendCommand

Console fields: `{"src_ip":"172.16.10.40"}`

```json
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
 "eventTime": "2026-01-01T08:03:17Z",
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
 "requestID": "3319bb8c-840d-4248-9ef5-6de6a39ec593",
 "eventID": "9844ac5d-2031-4f08-8df1-7240b7071b30",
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
```

### r7ea12 · row 16 · T+3:31 · AWS CloudTrail · high · benign 

Feed line: web-orders-instance (i-0b82e4d6a9c1f7350) called GetSecretValue

Console fields: `{"src_ip":"198.51.100.63"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROACA373A3661A381421:i-0b82e4d6a9c1f7350",
  "arn": "arn:aws:sts::677005474693:assumed-role/web-orders-instance/i-0b82e4d6a9c1f7350",
  "accountId": "677005474693",
  "accessKeyId": "ASIAN4XD7PK2JEXAMPLE",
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
 "eventTime": "2026-01-01T08:03:31Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.63",
 "userAgent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.1.109-118.189.amzn2023.x86_64 md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard Botocore/1.35.36",
 "requestParameters": {
  "secretId": "prod/orders/db-credentials"
 },
 "responseElements": null,
 "requestID": "fc5a0fd8-bdb5-4488-9891-813531d8e037",
 "eventID": "7dc9ec2a-1d51-4373-b82b-ce1ddc493263",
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
```

### r7ea02 · row 20 · T+4:26 · AWS CloudTrail · low · tp T1078.004

Feed line: svc-ops-runbook called GetCallerIdentity

Console fields: `{"src_ip":"192.0.2.184","user_email":"svc-ops-runbook@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:04:26Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.184",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "b73a7ff2-fdfd-44e1-b3a2-6ff1cc682b29",
 "eventID": "1202d1f6-6e7c-4c77-8d77-fcae1b7c77e0",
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
```

### r7ea03 · row 21 · T+4:39 · AWS CloudTrail · low · tp T1580

Feed line: svc-ops-runbook called DescribeInstanceInformation

Console fields: `{"src_ip":"192.0.2.184","user_email":"svc-ops-runbook@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:04:38Z",
 "eventSource": "ssm.amazonaws.com",
 "eventName": "DescribeInstanceInformation",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.184",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#ssm.describe-instance-information",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "2b45d197-c8f8-4308-a4a9-540c3ac6e403",
 "eventID": "c4d3c4a8-80f4-40da-b4aa-2876dbc11ff7",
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
```

### r7ea04 · row 24 · T+5:17 · AWS CloudTrail · medium · tp T1651

Feed line: svc-ops-runbook called SendCommand

Console fields: `{"src_ip":"192.0.2.184","user_email":"svc-ops-runbook@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:05:16Z",
 "eventSource": "ssm.amazonaws.com",
 "eventName": "SendCommand",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.184",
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
 "requestID": "e53cb05f-2ae1-4dea-9911-af9824d78da6",
 "eventID": "15217684-2041-46d9-b590-a25079a5d67f",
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
```

### r7ea05 · row 26 · T+5:45 · AWS CloudTrail · low · tp T1651

Feed line: svc-ops-runbook called GetCommandInvocation

Console fields: `{"src_ip":"192.0.2.184","user_email":"svc-ops-runbook@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:05:44Z",
 "eventSource": "ssm.amazonaws.com",
 "eventName": "GetCommandInvocation",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.184",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#ssm.get-command-invocation",
 "requestParameters": {
  "commandId": "5d2c8e10-7b41-4f6a-9c3e-a1f0b2d47c95",
  "instanceId": "i-0b82e4d6a9c1f7350"
 },
 "responseElements": null,
 "requestID": "b8ce1bee-3c92-4013-91ac-8319b74a34ee",
 "eventID": "ca5eb336-9cc0-45db-b7a9-f07718b270ff",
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
```

### r7ea06 · row 27 · T+5:59 · AWS GuardDuty · high · tp T1071.001

Feed line: Alert: Backdoor:EC2/C&CActivity.B

Console fields: `{"src_ip":"203.0.113.122","mitre_technique":"T1071.001","mitre_tactic":"Command and Control","is_detection":true,"dst_port":443}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "82fcd1e4bab830781c4f47753d440916",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/82fcd1e4bab830781c4f47753d440916",
 "type": "Backdoor:EC2/C&CActivity.B",
 "resource": {
  "resourceType": "Instance",
  "instanceDetails": {
   "instanceId": "i-0b82e4d6a9c1f7350",
   "instanceType": "t3.large",
   "launchTime": "2026-01-01T08:05:59.358Z",
   "iamInstanceProfile": {
    "arn": "arn:aws:iam::677005474693:instance-profile/ec2-profile",
    "id": "AIPA3692C3B257F81BCBC"
   },
   "networkInterfaces": [
    {
     "privateIpAddress": "10.0.3.47",
     "publicIp": "203.0.113.122",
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
     "ipAddressV4": "203.0.113.122",
     "organization": {
      "asn": "9009",
      "asnOrg": "M247 EUROPE SRL",
      "isp": "M247 EUROPE SRL",
      "org": "M247 EUROPE SRL"
     },
     "country": {
      "countryName": "Romania",
      "countryCode": "RO"
     },
     "city": {
      "cityName": "Bucharest"
     },
     "geoLocation": {
      "lat": 44.43,
      "lon": 26.1
     }
    }
   }
  },
  "resourceRole": "ACTOR",
  "eventFirstSeen": "2026-01-01T08:05:59.358Z",
  "eventLastSeen": "2026-01-01T08:05:59.358Z",
  "archived": false,
  "count": 1
 },
 "severity": 8,
 "createdAt": "2026-01-01T08:05:59.358Z",
 "updatedAt": "2026-01-01T08:05:59.358Z",
 "title": "An EC2 instance is querying an IP that is associated with a known command and control server.",
 "description": "An EC2 instance in your AWS environment is involved in activity GuardDuty classifies as Backdoor (c&cactivity b)."
}
```

### r7ea07 · row 29 · T+6:28 · AWS CloudTrail · low · tp T1078.004

Feed line: web-orders-instance (i-0b82e4d6a9c1f7350) called GetCallerIdentity

Console fields: `{"src_ip":"198.51.100.63"}`

```json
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
 "eventTime": "2026-01-01T08:06:27Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.63",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "4620d5e0-1bbe-40c7-a702-d4c7aea60a62",
 "eventID": "d832b437-43fb-45e3-b1b5-cb1d5a9acee6",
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
```

### r7ea08 · row 30 · T+6:40 · AWS CloudTrail · medium · tp T1555.006

Feed line: web-orders-instance (i-0b82e4d6a9c1f7350) called ListSecrets

Console fields: `{"src_ip":"198.51.100.63"}`

```json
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
 "eventTime": "2026-01-01T08:06:39Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "ListSecrets",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.63",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#secretsmanager.list-secrets",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "5e5766b3-9c68-4bca-add5-5bb3d8e4b382",
 "eventID": "3a2162c8-c669-4798-b490-68d3a64efcb3",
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
```

### r7ea09 · row 32 · T+7:08 · AWS CloudTrail · high · tp T1555.006

Feed line: web-orders-instance (i-0b82e4d6a9c1f7350) called GetSecretValue

Console fields: `{"src_ip":"198.51.100.63"}`

```json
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
 "eventTime": "2026-01-01T08:07:08Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.63",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#secretsmanager.get-secret-value",
 "requestParameters": {
  "secretId": "prod/orders/db-credentials"
 },
 "responseElements": null,
 "requestID": "bee8e9b2-2240-4ec9-9643-7b94de753884",
 "eventID": "abdac986-58f1-4984-b0d1-4a16655571da",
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
```

### r7ea10 · row 33 · T+7:24 · AWS CloudTrail · high · tp T1555.006

Feed line: web-orders-instance (i-0b82e4d6a9c1f7350) called GetSecretValue

Console fields: `{"src_ip":"198.51.100.63"}`

```json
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
 "eventTime": "2026-01-01T08:07:23Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.63",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#secretsmanager.get-secret-value",
 "requestParameters": {
  "secretId": "prod/payments/psp-webhook-signing"
 },
 "responseElements": null,
 "requestID": "454e35b5-de89-42e2-b139-94a63b2e7efb",
 "eventID": "af6a31b5-7052-4c4e-b942-2115baf9654d",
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
```

### r7ea11 · row 37 · T+8:03 · AWS GuardDuty · medium · tp T1555.006

Feed line: Alert: CredentialAccess:IAMUser/AnomalousBehavior

Console fields: `{"src_ip":"198.51.100.63","mitre_technique":"T1555.006","mitre_tactic":"Credential Access","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "d161ade9cc5c1d100e6c5055c1652bdd",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/d161ade9cc5c1d100e6c5055c1652bdd",
 "type": "CredentialAccess:IAMUser/AnomalousBehavior",
 "resource": {
  "resourceType": "AccessKey",
  "accessKeyDetails": {
   "accessKeyId": "ASIAY7CV4MR3HEXAMPLE",
   "principalId": "AROACA373A3661A381421:i-0b82e4d6a9c1f7350",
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
     "ipAddressV4": "198.51.100.63",
     "organization": {
      "asn": "16509",
      "asnOrg": "AMAZON-02",
      "isp": "AMAZON-02",
      "org": "AMAZON-02"
     },
     "country": {
      "countryName": "United States",
      "countryCode": "US"
     },
     "city": {
      "cityName": "Ashburn"
     },
     "geoLocation": {
      "lat": 39.04,
      "lon": -77.49
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:07:08.312Z",
  "eventLastSeen": "2026-01-01T08:07:08.312Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:08:02.818Z",
 "updatedAt": "2026-01-01T08:08:02.818Z",
 "title": "An API used to gain access to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as CredentialAccess (anomalous behavior)."
}
```

