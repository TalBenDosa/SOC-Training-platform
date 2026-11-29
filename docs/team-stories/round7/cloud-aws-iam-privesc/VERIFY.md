# AWS IAM privilege escalation: verification

Stories: `cloud-aws-iam-privesc-passrole-instance` (team) and `cloud-aws-iam-privesc-policy-version` (solo).
Sources S1 ... S26 are in `evidence.json`. The rows as a trainee reads them are in the appendix at the end, produced by
building the team timeline with the story pinned (`buildTeamTimeline("rocketstack", "hard", "r7-render", <team id>)`)
and passing each story row through the native renderer the feed uses (`nativeView`).

## Level 1: each log on its own

Every row has an entry in `evidence.json` (`rows[]`) with the document that shows the operation and the fields checked.
Summary by record type:

| Record | Real operation, spelled as the product spells it | Would this source record it | Fields and values |
|---|---|---|---|
| `GetCallerIdentity` (STS) | yes (S15) | yes, management event, read-only | request and response `null`; IAM user with `AKIA` key, role session with `ASIA` key |
| `ListUsers`, `ListRoles`, `ListInstanceProfiles`, `ListAttachedUserPolicies`, `ListPolicyVersions`, `GetPolicy` (IAM) | yes (S26, S13) | yes: every authenticated IAM call is logged (S1), in us-east-1 | entity parameters in camelCase (`userName`, `policyArn`) as in S13 and S14; read-only, no response |
| `ListUsers` and `CreateUser` refused | `errorCode` `AccessDenied` (repo card) | yes, failed calls are logged | `errorCode` only on the failed call, `responseElements` `null`; `errorMessage` left out (wording not verified) |
| `RunInstances` (EC2) | yes (S12, S18, S19) | yes, in the instance's region | request: `instancesSet.items[]`, `instanceType`, `subnetId`, `monitoring.enabled`, `disableApiTermination`; response: per instance `instanceId`, `imageId`, `instanceType`, `instanceState {0, pending}`, `iamInstanceProfile.arn`, `subnetId`, `vpcId`, `monitoring.state`, `placement.tenancy`. A subset of a real response, nothing that a real response lacks |
| `AssumeRole` by EC2 (STS) | yes (S10) | yes | `userIdentity` is exactly `{type: AWSService, invokedBy: ec2.amazonaws.com}`; `sourceIPAddress` and `userAgent` are `ec2.amazonaws.com`; session name is the instance id; credentials in the response; `resources[]`; no `tlsDetails` |
| `AttachUserPolicy` (IAM) | yes (S11: the same call by an instance role session) | yes | `requestParameters {userName, policyArn}`, response `null`; session carries `ec2RoleDelivery` `2.0` (S20) |
| `TerminateInstances` (EC2) | yes (S16) | yes | request `instancesSet.items[].instanceId`; response `currentState {32, shutting-down}`, `previousState {16, running}` |
| `CreateAccessKey`, `CreateUser` (IAM) | yes (repo card samples A6, A7) | yes | response `accessKey.accessKeyId` is the key the next row uses; `user` block derived by the module |
| `CreatePolicyVersion` (IAM) | yes (S7, S9) | yes | `policyArn`, `policyDocument` as a JSON string, `setAsDefault` as a boolean; response `policyVersion {versionId, isDefaultVersion}` |
| `ListBuckets` (S3) | yes (repo card sample A2) | yes, management event | `requestParameters.Host`, `additionalEventData` |
| GuardDuty `Discovery:IAMUser/AnomalousBehavior` | current finding type (S3) | CloudTrail management events are its data source (S3) | resource type `AccessKey`, severity 2 (Low) |
| GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior` | current finding type (S3) | same | severity 5 (Medium); for the instance session `userType` is `AssumedRole` |
| ServiceNow change request | repo emitter and card | the change system | table `change_request` |

Nothing is present that the product never emits, as far as the fetched sources show. What could not be verified is
listed in `evidence.json` under `unverified` and was left out of the rows.

## Level 2: the logs as a story (team)

**Can a Tier-1 find the first sign without knowing the answer, and is the look-alike a real trap?**
Yes. Two GuardDuty findings land in the alert queue: Discovery (Low) on the build key, then PrivilegeEscalation
(Medium) on a role session. Neither row says what happened: the titles are the product's generic statements, the feed
descriptions read "Alert: Discovery:IAMUser/AnomalousBehavior" and "svc-ami-bake called RunInstances". The trap is
real: the bake's `RunInstances` uses the same user and the same access key as the attack's, both have a service
`AssumeRole` right after them, and the request and response field sets are identical (asserted in the round test).
A change ticket for the bake is open (state Implement), which invites closing everything about `svc-ami-bake` as
planned work. The difference is in values: private source address with a VPC endpoint against a public address, Boto3
against the AWS CLI, `ami-bake-instance` against `platform-admin-automation` in the response.

**Can every step of the kill chain table be proven from the rows, and does every pivot match?**
Yes. The round test follows the chain on all three companies: the instance profile in the `RunInstances` response names
the role that EC2 then assumes; the `AssumeRole` session name equals the instance id of the response; the key in the
`AssumeRole` response is the key of the session that calls `AttachUserPolicy`; the policy's target is the user that
launched the instance; the terminated instance is that instance; the key minted by `CreateAccessKey` is the key of
the last row. Each GuardDuty finding names a key, an address and an API that one CloudTrail row shows together.

**Is the order physically possible?**
Yes. The key is refused `ListUsers` before the grant and creates a key for another user only after it. The role
session acts after `AssumeRole`, and its `sessionContext.attributes.creationDate` is the `AssumeRole` time (this was
wrong in the first render, see below). The instance is terminated after it acted. The minted administrator key is
used after it exists. As authored, the session attaches the policy 2.6 minutes after launch, which is plausible for
an instance that runs a script at boot; the team feed compresses the story but keeps the order.

**Does any row contradict another?**
Three contradictions were found by reading the render, and fixed:

1. The instance session's `creationDate` was hours before the instance existed (the module derives it per role when
   it is not authored). The story now authors it as the `AssumeRole` time. The engine re-times it with the story, but
   printed it with milliseconds; `awsPrincipal` in `cloud-shared.ts` now prints an authored session time to the second,
   as CloudTrail does.
2. The launched instance's `privateIpAddress` stayed in the authoring subnet while the bake instance's was moved into
   the company's subnet: the engine re-homes only addresses that appear as a row's source or destination. The field is
   left out of both launches.
3. On quantumbank and globallogis the EC2 and STS rows said us-east-1 although the company's home region is
   eu-central-2 or eu-central-1 (the emitter stamps us-east-1). The round's rows now name no region, so regional
   services render in the company's home region and IAM in us-east-1, where AWS records it.

No remaining contradiction: one account per company, one access key per principal, one address per actor, one ARN
form per session.

**Is there a step the story text claims that no row shows?**
No. The descriptions state the call, the caller and the address only. Two sentences that linked rows for the reader
("the same key was refused ListUsers earlier") were removed. How the key leaked and what ran on the instance are
stated as not logged in STORY.md and are not claimed anywhere in the rows.

**Would the real product raise this alert on this activity, with this wording?**
Probably, not certainly. Both finding types are machine-learning detections on CloudTrail management events (S3).
`ListInstanceProfiles` is a list operation of the kind the Discovery type covers; `AttachUserPolicy` is the kind of
call the PrivilegeEscalation type covers ("operations that change IAM policies, roles, and users"). Whether the model
fires depends on the principal's history, which the story supports (a build key that never called IAM, an instance
role that never changed a user). The `title` text is the finding type's statement from the AWS page; that the
finding's own `title` field carries exactly this sentence is not verified. No finding that would be wrong is present:
there is correctly no `InstanceCredentialExfiltration` finding, because the credentials never leave the instance.

## Level 2: the solo twin

- First sign: one GuardDuty PrivilegeEscalation finding (Medium) on the data job's key. The look-alike is the
  Terraform pipeline's own `CreatePolicyVersion` on the same policy, also `setAsDefault` true, with an approved
  change. Same request and response shape. The difference is the document (two S3 read actions on one bucket against
  `Action *` on `Resource *`), the caller (pipeline role inside the VPC against the job's own key from outside) and
  the client.
- Proof: the refused `CreateUser` precedes version v4, the same call succeeds after it, with the same key (asserted).
  v3 then v4 respects the five-version limit (S7).
- Order: the user is created before the policy is attached to it and before its key is minted; the key is used last.
- Not claimed: what the earlier versions allowed.

## Engine behaviour observed (not story defects)

- GuardDuty `service.eventFirstSeen` and `eventLastSeen` equal the finding's own time, not the API call's time, and
  `description` is a generic sentence. This is the native module's behaviour for every story.
- `AssumeRole` renders `readOnly: false`. AWS documents it as read-only (S1); the AWS fidelity gate expects `false`.
- In the team feed the look-alike rows land minutes before the attack rows (authored a day apart): the engine's
  re-timing keeps order, not distance.
- The team feed replaces authored descriptions with neutral ones ("System called AssumeRole").

## Appendix A: where the story is offered

`teamStoryPool` per company and difficulty, and for a named organisation per Environment:

```
POOL rocketstack easy: in pool = false; solo in pool = false
POOL rocketstack medium: in pool = false; solo in pool = false
POOL rocketstack hard: in pool = true; solo in pool = false
POOL quantumbank easy: in pool = false; solo in pool = false
POOL quantumbank medium: in pool = false; solo in pool = false
POOL quantumbank hard: in pool = true; solo in pool = false
NAMED ORG env aws medium: in pool = false
NAMED ORG env aws hard: in pool = true
NAMED ORG env azure+linux medium: in pool = false
NAMED ORG env azure+linux hard: in pool = false
NAMED ORG env azure+aws medium: in pool = false
NAMED ORG env azure+aws hard: in pool = true
```

## Appendix B: the team story as the trainee reads it (rocketstack, hard, story pinned)

Each block is one feed row: the feed's own description, then the native record the row opens to. Times are the
session's (the engine re-times the story), outside addresses are the session's draw.

```
TIMELINE rocketstack hard pinned: 119 entries, 16 story rows; channels feed,inject
first story row at index 17, last at 61

=== r7pa00__17  +187s  channel=feed
body keys: ts, source, vendor, event_type, severity, user_email, description, raw, id, tier
vendor=ServiceNow ITSM severity=informational ts=2026-01-01T08:03:07.159Z is_detection=undefined
description: Ticket CHG0064102 (Implement): Weekly golden image bake: pipeline user svc-ami-bake launches one builder instance with the ami-bake-instance profile
servicenow/change_request
{
 "result": {
  "sys_id": "5f2958efb205d570b450be3805b4d0bf",
  "number": "CHG0064102",
  "sys_class_name": "change_request",
  "state": "-1",
  "active": "true",
  "short_description": "Weekly golden image bake: pipeline user svc-ami-bake launches one builder instance with the ami-bake-instance profile",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/36b43672192853873b09ce2aabf3f176",
   "value": "36b43672192853873b09ce2aabf3f176"
  },
  "sys_updated_on": "2026-01-01 08:03:07",
  "sys_updated_by": "system",
  "sys_mod_count": "2",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}

=== r7pa01__19  +206s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=low ts=2026-01-01T08:03:26.128Z is_detection=undefined
description: svc-ami-bake called RunInstances
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:03:26Z",
 "eventSource": "ec2.amazonaws.com",
 "eventName": "RunInstances",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "instancesSet": {
   "items": [
    {
     "imageId": "ami-0e91b5d7c3a2f4068",
     "minCount": 1,
     "maxCount": 1
    }
   ]
  },
  "instanceType": "t3.medium",
  "subnetId": "subnet-0b61d4e8a27c935f1",
  "monitoring": {
   "enabled": false
  },
  "disableApiTermination": false
 },
 "responseElements": {
  "requestId": "bc5bd14c-000a-49e1-8240-774c71aed227",
  "reservationId": "r-2e5a57cf83d5a2f88",
  "ownerId": "677005474693",
  "groupSet": {},
  "instancesSet": {
   "items": [
    {
     "instanceId": "i-04c9e2b7a1f63d80e",
     "imageId": "ami-0e91b5d7c3a2f4068",
     "instanceType": "t3.medium",
     "instanceState": {
      "code": 0,
      "name": "pending"
     },
     "iamInstanceProfile": {
      "arn": "arn:aws:iam::677005474693:instance-profile/ami-bake-instance"
     },
     "subnetId": "subnet-0b61d4e8a27c935f1",
     "vpcId": "vpc-07a2c4e19b63d8f05",
     "monitoring": {
      "state": "disabled"
     },
     "placement": {
      "tenancy": "default"
     }
    }
   ]
  }
 },
 "requestID": "9b8cd0b3-6d32-41ea-89c1-d28b7fa66a49",
 "eventID": "6e6ddaa9-a100-4291-a092-b893fbaa3977",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
 },
 "vpcEndpointId": "vpce-04c3a1074bc53e84d",
 "vpcEndpointAccountId": "677005474693"
}

=== r7pa02__22  +241s  channel=feed
body keys: ts, source, vendor, event_type, severity, description, raw, id, tier
vendor=AWS CloudTrail severity=informational ts=2026-01-01T08:04:01.368Z is_detection=undefined
description: System called AssumeRole
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:04:01Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "AssumeRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "ec2.amazonaws.com",
 "userAgent": "ec2.amazonaws.com",
 "requestParameters": {
  "roleArn": "arn:aws:iam::677005474693:role/ami-bake-instance",
  "roleSessionName": "i-04c9e2b7a1f63d80e"
 },
 "responseElements": {
  "credentials": {
   "accessKeyId": "ASIAK8DM3RW7PEXAMPLE",
   "sessionToken": "IQoJb3JpZ2luX2VjETpO9NaNn4EK4Q4shIpGDsFZGd1YrDlenb2jDpKKyQyvtA1oaau3j8YNN+tt/",
   "expiration": "Jan 1, 2026 9:04:01 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA0DFE2F56E8762E472:i-04c9e2b7a1f63d80e",
   "arn": "arn:aws:sts::677005474693:assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e"
  }
 },
 "requestID": "0462dd4a-6c04-41b9-b50f-a6c64d40d569",
 "eventID": "8e93525e-28a2-4996-bf0d-c43ec27f6dff",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "resources": [
  {
   "ARN": "arn:aws:iam::677005474693:role/ami-bake-instance",
   "accountId": "677005474693",
   "type": "AWS::IAM::Role"
  }
 ]
}

=== r7pa03__24  +260s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=informational ts=2026-01-01T08:04:20.408Z is_detection=undefined
description: 172.16.10.31 called GetCallerIdentity
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA0DFE2F56E8762E472:i-04c9e2b7a1f63d80e",
  "arn": "arn:aws:sts::677005474693:assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e",
  "accountId": "677005474693",
  "accessKeyId": "ASIAK8DM3RW7PEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROA0DFE2F56E8762E472",
    "arn": "arn:aws:iam::677005474693:role/ami-bake-instance",
    "accountId": "677005474693",
    "userName": "ami-bake-instance"
   },
   "attributes": {
    "creationDate": "2026-01-01T08:04:01Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:04:20Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.31",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "ad1af6ec-5ca4-4dcf-9ed8-fec01f46204a",
 "eventID": "0e3d1daa-f0d1-4c50-8331-7013a2f71a6a",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
 },
 "vpcEndpointId": "vpce-c97225ed6b4f95dce",
 "vpcEndpointAccountId": "677005474693"
}

=== r7pa04__28  +291s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=low ts=2026-01-01T08:04:51.149Z is_detection=undefined
description: svc-ami-bake called GetCallerIdentity
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:04:51Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "d089eb38-62b9-495e-93a6-5f1a3aa3b0f5",
 "eventID": "4d6bb9ec-a190-4437-86e3-82160ee4281f",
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

=== r7pa05__30  +312s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=low ts=2026-01-01T08:05:11.927Z is_detection=undefined
description: svc-ami-bake called ListUsers
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:05:11Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListUsers",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-users",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "feddb97d-c79f-4e54-975b-f60b9d6203bf",
 "eventID": "90d5dd83-14ee-4451-af72-3d087e490a0b",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "errorCode": "AccessDenied",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa06__35  +355s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=medium ts=2026-01-01T08:05:55.186Z is_detection=undefined
description: svc-ami-bake called ListRoles
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:05:55Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListRoles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-roles",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "c456f26a-96da-4ce8-8ea3-185ffc18ddeb",
 "eventID": "4b1b1203-946b-4b67-80d8-fb7973e0ed1b",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa07__38  +387s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=medium ts=2026-01-01T08:06:27.246Z is_detection=undefined
description: svc-ami-bake called ListInstanceProfiles
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:06:27Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListInstanceProfiles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-instance-profiles",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "d5e2c56e-450f-493c-862e-0676e69817ba",
 "eventID": "e0eac6e2-3912-4973-88d4-589d54f3e099",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa08__42  +430s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, mitre_technique, mitre_tactic, is_detection, description, raw, id, tier
vendor=AWS GuardDuty severity=low ts=2026-01-01T08:07:09.581Z is_detection=true
description: Alert: Discovery:IAMUser/AnomalousBehavior
aws_guardduty/Finding
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "d4e63cd090dd416e257c403bc384248f",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/d4e63cd090dd416e257c403bc384248f",
 "type": "Discovery:IAMUser/AnomalousBehavior",
 "resource": {
  "resourceType": "AccessKey",
  "accessKeyDetails": {
   "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
   "principalId": "AIDA54474B3412DFF5449",
   "userType": "IAMUser",
   "userName": "svc-ami-bake"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "ListInstanceProfiles",
    "serviceName": "iam.amazonaws.com",
    "callerType": "Remote IP",
    "remoteIpDetails": {
     "ipAddressV4": "192.0.2.192"
    }
   }
  },
  "resourceRole": "TARGET",
  "additionalInfo": {},
  "evidence": null,
  "eventFirstSeen": "2026-01-01T08:07:09.581Z",
  "eventLastSeen": "2026-01-01T08:07:09.581Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:07:09.581Z",
 "updatedAt": "2026-01-01T08:07:09.581Z",
 "title": "An API commonly used to discover resources was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Discovery (anomalous behavior)."
}

=== r7pa09__44  +449s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=medium ts=2026-01-01T08:07:28.847Z is_detection=undefined
description: svc-ami-bake called RunInstances
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:07:28Z",
 "eventSource": "ec2.amazonaws.com",
 "eventName": "RunInstances",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#ec2.run-instances",
 "requestParameters": {
  "instancesSet": {
   "items": [
    {
     "imageId": "ami-0c3f6a1d92b47e850",
     "minCount": 1,
     "maxCount": 1
    }
   ]
  },
  "instanceType": "t3.micro",
  "subnetId": "subnet-0b61d4e8a27c935f1",
  "monitoring": {
   "enabled": false
  },
  "disableApiTermination": false
 },
 "responseElements": {
  "requestId": "29f75bae-6b56-4562-9bee-c92b258120db",
  "reservationId": "r-c5ce63e8d93599406",
  "ownerId": "677005474693",
  "groupSet": {},
  "instancesSet": {
   "items": [
    {
     "instanceId": "i-0a7d3f91c2e84b6d5",
     "imageId": "ami-0c3f6a1d92b47e850",
     "instanceType": "t3.micro",
     "instanceState": {
      "code": 0,
      "name": "pending"
     },
     "iamInstanceProfile": {
      "arn": "arn:aws:iam::677005474693:instance-profile/platform-admin-automation"
     },
     "subnetId": "subnet-0b61d4e8a27c935f1",
     "vpcId": "vpc-07a2c4e19b63d8f05",
     "monitoring": {
      "state": "disabled"
     },
     "placement": {
      "tenancy": "default"
     }
    }
   ]
  }
 },
 "requestID": "dc0a558e-4484-4a93-a89a-069e6e186044",
 "eventID": "8f67770a-56f6-4146-99e4-6bda4e44c00e",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
 }
}

=== r7pa10__47  +481s  channel=feed
body keys: ts, source, vendor, event_type, severity, description, raw, id, tier
vendor=AWS CloudTrail severity=low ts=2026-01-01T08:08:00.574Z is_detection=undefined
description: System called AssumeRole
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:08:00Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "AssumeRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "ec2.amazonaws.com",
 "userAgent": "ec2.amazonaws.com",
 "requestParameters": {
  "roleArn": "arn:aws:iam::677005474693:role/platform-admin-automation",
  "roleSessionName": "i-0a7d3f91c2e84b6d5"
 },
 "responseElements": {
  "credentials": {
   "accessKeyId": "ASIAT6QX9LB2NEXAMPLE",
   "sessionToken": "IQoJb3JpZ2luX2VjEnafAbFqrLdvQeOGxiowAQyAMZTRjaesaIJSUQRSdkg17Fyslr/7z8G9dpIYF",
   "expiration": "Jan 1, 2026 9:08:00 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA04FB8B756D31FA059:i-0a7d3f91c2e84b6d5",
   "arn": "arn:aws:sts::677005474693:assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5"
  }
 },
 "requestID": "43e5f330-cd34-480f-b3d0-1ac8c454bc5c",
 "eventID": "a6d0df76-c03b-4011-b1d3-a5999ef3c560",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "resources": [
  {
   "ARN": "arn:aws:iam::677005474693:role/platform-admin-automation",
   "accountId": "677005474693",
   "type": "AWS::IAM::Role"
  }
 ]
}

=== r7pa11__49  +505s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, it_check, id, tier
vendor=AWS CloudTrail severity=high ts=2026-01-01T08:08:24.688Z is_detection=undefined
description: 198.51.100.223 changed a cloud role
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA04FB8B756D31FA059:i-0a7d3f91c2e84b6d5",
  "arn": "arn:aws:sts::677005474693:assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5",
  "accountId": "677005474693",
  "accessKeyId": "ASIAT6QX9LB2NEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROA04FB8B756D31FA059",
    "arn": "arn:aws:iam::677005474693:role/platform-admin-automation",
    "accountId": "677005474693",
    "userName": "platform-admin-automation"
   },
   "attributes": {
    "creationDate": "2026-01-01T08:08:00Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:08:24Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "AttachUserPolicy",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.223",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#iam.attach-user-policy",
 "requestParameters": {
  "userName": "svc-ami-bake",
  "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
 },
 "responseElements": null,
 "requestID": "8552bb5b-57cf-4281-a153-8f5093e840fb",
 "eventID": "9fe39ddc-152c-49f3-a2f6-98b4ae274000",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa12__54  +548s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, mitre_technique, mitre_tactic, is_detection, description, raw, id, tier
vendor=AWS GuardDuty severity=medium ts=2026-01-01T08:09:08.361Z is_detection=true
description: Alert: PrivilegeEscalation:IAMUser/AnomalousBehavior
aws_guardduty/Finding
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "618173b8f4af3f90dd67cdb14d89891c",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/618173b8f4af3f90dd67cdb14d89891c",
 "type": "PrivilegeEscalation:IAMUser/AnomalousBehavior",
 "resource": {
  "resourceType": "AccessKey",
  "accessKeyDetails": {
   "accessKeyId": "ASIAT6QX9LB2NEXAMPLE",
   "principalId": "AROA04FB8B756D31FA059:platform-admin-automation",
   "userType": "AssumedRole",
   "userName": "platform-admin-automation"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "AttachUserPolicy",
    "serviceName": "iam.amazonaws.com",
    "callerType": "Remote IP",
    "remoteIpDetails": {
     "ipAddressV4": "198.51.100.223"
    }
   }
  },
  "resourceRole": "TARGET",
  "additionalInfo": {},
  "evidence": null,
  "eventFirstSeen": "2026-01-01T08:09:08.361Z",
  "eventLastSeen": "2026-01-01T08:09:08.361Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:09:08.361Z",
 "updatedAt": "2026-01-01T08:09:08.361Z",
 "title": "An API commonly used to obtain high-level permissions to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as PrivilegeEscalation (anomalous behavior)."
}

=== r7pa13__56  +569s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=medium ts=2026-01-01T08:09:28.939Z is_detection=undefined
description: svc-ami-bake called TerminateInstances
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:09:28Z",
 "eventSource": "ec2.amazonaws.com",
 "eventName": "TerminateInstances",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#ec2.terminate-instances",
 "requestParameters": {
  "instancesSet": {
   "items": [
    {
     "instanceId": "i-0a7d3f91c2e84b6d5"
    }
   ]
  }
 },
 "responseElements": {
  "instancesSet": {
   "items": [
    {
     "instanceId": "i-0a7d3f91c2e84b6d5",
     "currentState": {
      "code": 32,
      "name": "shutting-down"
     },
     "previousState": {
      "code": 16,
      "name": "running"
     }
    }
   ]
  }
 },
 "requestID": "a7dbbdf8-3f1d-4ec3-880c-d7be482971c0",
 "eventID": "d4ed2949-5d28-4f1f-9e43-0a4fd94b038f",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
 }
}

=== r7pa14__59  +601s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, it_check, id, tier
vendor=AWS CloudTrail severity=high ts=2026-01-01T08:10:00.956Z is_detection=undefined
description: svc-ami-bake changed a cloud role
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA54474B3412DFF5449",
  "arn": "arn:aws:iam::677005474693:user/svc-ami-bake",
  "accountId": "677005474693",
  "accessKeyId": "AKIAV3HN8QT6WEXAMPLE",
  "userName": "svc-ami-bake"
 },
 "eventTime": "2026-01-01T08:10:00Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "CreateAccessKey",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.create-access-key",
 "requestParameters": {
  "userName": "ops-breakglass"
 },
 "responseElements": {
  "accessKey": {
   "userName": "ops-breakglass",
   "accessKeyId": "AKIAE4WK7ZD9REXAMPLE",
   "status": "Active",
   "createDate": "Jan 1, 2026 8:10:00 AM"
  }
 },
 "requestID": "403f6fd0-3865-44af-add3-698eeb1f05fc",
 "eventID": "8a106366-0f26-44ab-b06c-34af646143a1",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa15__61  +623s  channel=feed
body keys: ts, source, vendor, event_type, severity, src_ip, description, raw, id, tier
vendor=AWS CloudTrail severity=high ts=2026-01-01T08:10:22.868Z is_detection=undefined
description: ops-breakglass called GetCallerIdentity
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDAE7899C35954E580FF",
  "arn": "arn:aws:iam::677005474693:user/ops-breakglass",
  "accountId": "677005474693",
  "accessKeyId": "AKIAE4WK7ZD9REXAMPLE",
  "userName": "ops-breakglass"
 },
 "eventTime": "2026-01-01T08:10:22Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.177",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "6aac3a55-6eb4-4cb8-8446-ab3823624add",
 "eventID": "302c846b-18ce-4253-bb69-e1195d40aa7b",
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

## Appendix C: the solo twin (rocketstack), one line per rendered record

| Row | Time | Source | Operation | Caller | Address |
|---|---|---|---|---|---|
| r7pv00 | 2026-11-24 13:10:00 | ServiceNow | change_request CHG0064087 | | |
| r7pv01 | 2026-11-24T13:20:00Z | CloudTrail us-east-1 | CreatePolicyVersion | AssumedRole assumed-role/terraform-apply/pipeline-9140 ASIAH2PV6MK9DEXAMPLE | 172.16.10.15 |
| r7pv02 | 2026-11-26T13:20:00Z | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv03 | 2026-11-26T13:20:36Z | CloudTrail us-east-1 | CreateUser (AccessDenied) | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv04 | 2026-11-26T13:21:12Z | CloudTrail us-east-1 | ListAttachedUserPolicies | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv05 | 2026-11-26T13:21:36Z | CloudTrail us-east-1 | GetPolicy | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv06 | 2026-11-26T13:21:54Z | CloudTrail us-east-1 | ListPolicyVersions | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv07 | 2026-11-26T13:24:00Z | CloudTrail us-east-1 | CreatePolicyVersion | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv08 | 2026-11-26T13:25:30.000Z | GuardDuty | PrivilegeEscalation:IAMUser/AnomalousBehavior (CreatePolicyVersion) | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv09 | 2026-11-26T13:27:00Z | CloudTrail us-east-1 | CreateUser | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv10 | 2026-11-26T13:27:18Z | CloudTrail us-east-1 | AttachUserPolicy | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv11 | 2026-11-26T13:27:36Z | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.158 |
| r7pv12 | 2026-11-26T14:15:00Z | CloudTrail us-east-1 | ListBuckets | IAMUser user/svc-etl-archive AKIAZ9LT4QB6XEXAMPLE | 192.0.2.163 |

## Appendix D: the team story on quantumbank (home region eu-central-2), one line per rendered record

| Row | Time | Source | Operation | Caller | Address |
|---|---|---|---|---|---|
| r7pa00 |  | ServiceNow | change_request CHG0064102 | | |
| r7pa01 | 2026-11-26T00:40:00Z | CloudTrail eu-central-2 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 |
| r7pa02 | 2026-11-26T00:40:24Z | CloudTrail eu-central-2 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa03 | 2026-11-26T00:43:00Z | CloudTrail eu-central-2 | GetCallerIdentity | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 10.100.1.31 |
| r7pa04 | 2026-11-27T02:40:00Z | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa05 | 2026-11-27T02:40:24Z | CloudTrail us-east-1 | ListUsers (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa06 | 2026-11-27T02:40:54Z | CloudTrail us-east-1 | ListRoles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa07 | 2026-11-27T02:41:18Z | CloudTrail us-east-1 | ListInstanceProfiles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa08 | 2026-11-27T02:42:30.000Z | GuardDuty | Discovery:IAMUser/AnomalousBehavior (ListInstanceProfiles) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa09 | 2026-11-27T02:46:00Z | CloudTrail eu-central-2 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa10 | 2026-11-27T02:46:24Z | CloudTrail eu-central-2 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa11 | 2026-11-27T02:49:00Z | CloudTrail us-east-1 | AttachUserPolicy | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 198.51.100.187 |
| r7pa12 | 2026-11-27T02:51:00.000Z | GuardDuty | PrivilegeEscalation:IAMUser/AnomalousBehavior (AttachUserPolicy) | AssumedRole platform-admin-automation ASIAT6QX9LB2NEXAMPLE | 198.51.100.187 |
| r7pa13 | 2026-11-27T02:52:00Z | CloudTrail eu-central-2 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa14 | 2026-11-27T02:54:00Z | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.100 |
| r7pa15 | 2026-11-27T03:11:00Z | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.222 |
