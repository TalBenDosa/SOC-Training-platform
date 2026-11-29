# AWS IAM privilege escalation: verification

Stories: `cloud-aws-iam-privesc-passrole-instance` (team) and `cloud-aws-iam-privesc-policy-version` (solo).
Sources S1 ... S36 are in `evidence.json`. The rows as a trainee reads them are in the appendix at the end, produced by
building the team timeline with the story pinned (`buildTeamTimeline("rocketstack", "hard", "r7-render", <team id>)`)
and passing each story row through the native renderer the feed uses (`nativeView`).

This document describes the story after the QA round of 2026-11-29 (five blind testers, report in
`C:\dev\soc-qa\aws-passrole\QA-REPORT.md`). The last section lists every tester finding and what was done with it.

## Level 1: each log on its own

Every row has an entry in `evidence.json` (`rows[]`) with the document that shows the operation and the fields checked.
Summary by record type:

| Record | Real operation, spelled as the product spells it | Would this source record it | Fields and values |
|---|---|---|---|
| `GetCallerIdentity` (STS) | yes (S15) | yes, management event, read-only | request and response `null`; IAM user with `AKIA` key, role session with `ASIA` key |
| `ListUsers`, `ListRoles`, `ListInstanceProfiles`, `ListAttachedUserPolicies`, `ListPolicyVersions`, `GetPolicy` (IAM) | yes (S26, S13) | yes: every authenticated IAM call is logged (S1), in us-east-1 | entity parameters in camelCase (`userName`, `policyArn`) as in S13 and S14; read-only, no response |
| `GetRole`, `ListAttachedRolePolicies` (IAM) | yes (S31, S32; S14 is a real `ListAttachedRolePolicies` record) | yes, as above | `requestParameters {roleName}`: the API's one required parameter, camelCase as S14 and the IAM examples (S1) print IAM parameters; read-only, no response |
| `ListUsers` and `CreateUser` refused | `errorCode` `AccessDenied` (repo card) | yes, failed calls are logged | `errorCode` and `errorMessage` only on the failed call, `responseElements` `null`. CloudTrail carries the service's message for authorization failures (S29); the text follows the form the IAM User Guide documents (S30): `User: <arn> is not authorized to perform: <action> because no identity-based policy allows the <action> action` |
| `RunInstances` (EC2) | yes (S12, S18, S19, S27) | yes, in the instance's region | request: `instancesSet.items[]`, `groupSet.items[].groupId`, `userData` `<sensitiveDataRemoved>`, `instanceType`, `subnetId`, `monitoring.enabled`, `disableApiTermination`, `iamInstanceProfile.arn` (S27 is a published record with exactly these request fields, S19 an AWS example without a profile); response: per instance `instanceId`, `imageId`, `instanceType`, `instanceState {0, pending}`, `iamInstanceProfile.arn`, `subnetId`, `vpcId`, `monitoring.state`, `placement.tenancy`. A subset of a real response, nothing that a real response lacks |
| `AssumeRole` by EC2 (STS) | yes (S10) | yes | `userIdentity` is exactly `{type: AWSService, invokedBy: ec2.amazonaws.com}`; `sourceIPAddress` and `userAgent` are `ec2.amazonaws.com`; session name is the instance id; credentials in the response; `resources[]`; no `tlsDetails` |
| `AttachUserPolicy` (IAM) | yes (S11: the same call by an instance role session) | yes | `requestParameters {userName, policyArn}`, response `null`; session carries `ec2RoleDelivery` `2.0` (S20) |
| `TerminateInstances` (EC2) | yes (S16) | yes | request `instancesSet.items[].instanceId`; response `currentState {32, shutting-down}`, `previousState {16, running}` |
| `CreateAccessKey`, `CreateUser` (IAM) | yes (repo card samples A6, A7) | yes | response `accessKey.accessKeyId` is the key the next row uses; `user` block derived by the module |
| `CreatePolicyVersion` (IAM) | yes (S7, S9) | yes | `policyArn`, `policyDocument` as a JSON string, `setAsDefault` as a boolean; response `policyVersion {versionId, isDefaultVersion}` |
| `ListBuckets` (S3) | yes (repo card sample A2) | yes, management event | `requestParameters.Host`, `additionalEventData` |
| GuardDuty `Discovery:IAMUser/AnomalousBehavior` | current finding type, default severity Low (S3) | CloudTrail management events are its data source (S3) | resource type `AccessKey`, severity 2; fields per the GetFindings response syntax (S33): `resource.accessKeyDetails {accessKeyId, principalId, userType, userName}`, `service.action.awsApiCallAction {api, serviceName, callerType, userAgent, remoteIpDetails {ipAddressV4, organization, country, city, geoLocation}}`, `service.eventFirstSeen` / `eventLastSeen` (the activity's time, S34), `createdAt` / `updatedAt` (S35) |
| GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior` | current finding type, default severity Medium (S3) | same | severity 5; for the instance session `userType` is `AssumedRole` and `principalId` is `<role id>:<instance id>` |
| ServiceNow change request | repo emitter and card | the change system | table `change_request` |

Nothing is present that the product never emits, as far as the fetched sources show. What could not be verified is
listed in `evidence.json` under `unverified` and was left out of the rows.

## Level 2: the logs as a story (team)

**Can a Tier-1 find the first sign without knowing the answer, and is the look-alike a real trap?**
Yes. Two GuardDuty findings land in the alert queue: Discovery (Low) on the build key, then PrivilegeEscalation
(Medium) on a role session. Neither row says what happened: the titles are the product's generic statements, the feed
lines read "Alert: Discovery:IAMUser/AnomalousBehavior" and "svc-ami-bake called RunInstances". The trap is real and
wider than before the QA round. The bake's `RunInstances` and `TerminateInstances` use the same user and the same
access key as the attack's; the pipeline makes a key for another user as the attacker later does; the inventory role
lists instance profiles; the bake instance reads a role. Every pair has identical request and response field sets and
the same severity (asserted in the round test), and every access key id in the feed has the same form (commit
2c66b37a). A change ticket for the bake is open, which invites closing everything about `svc-ami-bake` as planned
work. The difference is in values: private address with a VPC endpoint, or the VPC's NAT address, against an outside
address; SDK or Terraform against the AWS CLI; `ami-bake-instance` against `platform-admin-automation`; a key used by
its own user from the runner against a key used from a second outside address.

**Can every step of the kill chain table be proven from the rows, and does every pivot match?**
Yes. The round test follows the chain on all three companies: the profile in the `RunInstances` request equals the one
in the response and names the role EC2 then assumes; the `AssumeRole` session name equals the instance id of the
response; the key in the `AssumeRole` response is the key of the session that calls `AttachUserPolicy`; the policy's
target is the user that launched the instance; the terminated instance is that instance; the key minted by
`CreateAccessKey` is the key of the last row. Each GuardDuty finding names a key, an address, an API, a user agent and
a principal id that one CloudTrail row shows together, and its activity time is that row's time. The address of the
granting call appears on three earlier rows of the VPC's own workloads, one of them the bake instance's session.

**Is the order physically possible?**
Yes. The key is refused `ListUsers` before the grant and creates a key for another user only after it. It reads the
administrative role before it launches with it. The role session acts after `AssumeRole`, and its
`sessionContext.attributes.creationDate` is the `AssumeRole` time. The instance is terminated after it acted. Each
finding is created after the call it describes; the second one after the instance is already terminated. The minted
administrator key is used after it exists. As authored, the session attaches the policy 2.6 minutes after launch,
which is plausible for an instance that runs its user data at boot; the team feed compresses the story but keeps the
order.

**Does any row contradict another?**
No remaining contradiction: one account per company, one access key per principal, one address per actor (the NAT
address is one address on five rows), one ARN form per session, one principal id per session in CloudTrail and in
GuardDuty. Regional services render in the company's home region, IAM in us-east-1, GuardDuty in the home region.
The instance's private address is not printed inside the `RunInstances` response (see STORY.md section 1).

**Is there a step the story text claims that no row shows?**
No. The descriptions state the call, the caller and the address only. That user data was supplied is now a row fact
(`userData` in the request); what it contained is stated as not logged. How the key leaked is not claimed in any row.

**Would the real product raise this alert on this activity, with this wording?**
Probably, not certainly. Both finding types are machine-learning detections on CloudTrail management events (S3).
`ListInstanceProfiles` is a list operation of the kind the Discovery type covers; `AttachUserPolicy` is the kind of
call the PrivilegeEscalation type covers. Whether the model fires depends on the principal's history, which the story
supports (a build key that never called IAM from outside, an instance role that never changed a user). The `title`
text is the finding type's statement from the AWS page; that the finding's own `title` field carries exactly this
sentence is not verified, and the `description` sentence is the native module's generic one. There is correctly no
`InstanceCredentialExfiltration` finding: the credentials are used from the instance through the account's own NAT
gateway, and those types are for a host outside AWS or an address of another account (S3).

## Level 2: the solo twin

- First sign: one GuardDuty PrivilegeEscalation finding (Medium) on the data job's key. The look-alike is the
  Terraform pipeline's own `CreatePolicyVersion` on the same policy, also `setAsDefault` true, with an approved
  change. Same request and response shape. The difference is the document (two S3 read actions on one bucket against
  `Action *` on `Resource *`), the caller (pipeline role inside the VPC against the job's own key from outside) and
  the client.
- Proof: the refused `CreateUser` precedes version v4 and now carries its `errorMessage`; the same call succeeds after
  it, with the same key (asserted). v3 then v4 respects the five-version limit (S7).
- Order: the user is created before the policy is attached to it and before its key is minted; the key is used last.
  The finding's activity time is the `CreatePolicyVersion` time.
- Not claimed: what the earlier versions allowed.

## Engine behaviour observed (not story defects)

- `AssumeRole` renders `readOnly: false`. AWS documents it as read-only (S1); the AWS fidelity gate expects `false`.
- In the team feed the look-alike rows land minutes before the attack rows (authored one and two days apart): the
  engine's re-timing keeps order, not distance. For the same reason the gap between a finding's `eventFirstSeen` and
  `createdAt` is some tens of seconds in the feed, shorter than authored.
- A GuardDuty finding's `description` is the native module's generic sentence for every story.
- An outside address no row placed is placed by the native modules in the company's head-office country with that
  country's carrier (the identity-provider modules do the same for the same address). The attacker's address in
  Appendix B therefore reads as a local carrier.

## QA round of 2026-11-29: every tester finding and its outcome

| Finding | Verdict | What was done | Source |
|---|---|---|---|
| C1 key ids of story rows end in EXAMPLE, background ones do not | confirmed | fixed earlier (2c66b37a): derived key ids take the authored form | |
| C2 `RunInstances` request lacks `iamInstanceProfile` and user data | confirmed | request now carries `iamInstanceProfile.arn`, `userData` `<sensitiveDataRemoved>` and `groupSet`, on both rows | S27 (a published record of the call with these fields), S21 |
| C2 also asks for a key pair in the request | not done | no fetched record shows `keyName` in a CloudTrail request; a launch with user data needs none | |
| C3 the granting call's address ties to nothing | confirmed | the address is the VPC's NAT address; three earlier look-alike rows show it; stated in STORY.md | S3 |
| C4 feed line "changed a cloud role", an address or "System" as actor | confirmed | `describeEvent` names the call and the caller (user, role and session, or service) | |
| C5 twin less severe than the attack row | confirmed | fixed earlier (250e23cd); the new twins follow the same rule | |
| C8 no `errorMessage` on denied calls | confirmed | the CloudTrail module prints it for `AccessDenied` on services whose action prefix is known | S29, S30 |
| G1 finding `principalId` ends in the role name | confirmed | it ends in the session name, equal to the CloudTrail record's | S33 |
| G2 all finding times equal | confirmed | `eventFirstSeen` / `eventLastSeen` are the call's time, `createdAt` / `updatedAt` the later finding time | S34, S35 |
| G3 `additionalInfo` empty, `evidence` null, bare address | partly | address now has country, city and organization; the call's user agent is added; `additionalInfo` and `evidence` are optional and are no longer printed empty. The content an AnomalousBehavior finding carries there was not found in a published record, so it is not made up | S33, S35 |
| Findings arrive far too fast | partly | the findings now follow the next attack step and carry the call's time. No documented delay figure was found; the feed's compression of time is the engine's | S36 |
| Instance role credentials expire after six hours, not one | not verified | the page the tester cites (S28) gives no lifetime; no AWS page read in this run gives one. The module's value is unchanged | S28 |
| No call checks the role or finds a subnet before the launch | confirmed for the role | `GetRole` and `ListAttachedRolePolicies` added. `DescribeSubnets` not added: the CloudTrail form of its request was not read in a source | S31, S32 |
| How a command ran on a short-lived instance cannot be proven | confirmed | `userData` in the request shows something was supplied; its content is never logged | S27 |
| No twin for IAM listing, `TerminateInstances`, `CreateAccessKey` for another user | confirmed | three twins added, plus the rotated key's first use | |
| The identical Boto3 string on three unrelated callers | confirmed | the inventory job and the new key's user have their own client builds | |
| S1, S2, S3 ticket rows | confirmed | fixed earlier (250e23cd) | |
| G4, C6, C7, endpoint and Okta findings | not this story | background and round 6 rows; not touched | |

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

Each block is one feed row: the feed's own line, then the native record the row opens to. Times are the
session's (the engine re-times the story), outside addresses are the session's draw.

```
TIMELINE rocketstack hard pinned: 127 entries, 23 story rows
first story row at index 16, last at 44

=== r7pa19  index 16  2026-01-01T08:02:56.262Z  vendor=AWS CloudTrail  severity=high
description: platform-pipeline-apply (pipeline-7733) called CreateAccessKey
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROAE5FE06389AE7931A2:pipeline-7733",
  "arn": "arn:aws:sts::677005474693:assumed-role/platform-pipeline-apply/pipeline-7733",
  "accountId": "677005474693",
  "accessKeyId": "ASIAW4GT7PD2QEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROAE5FE06389AE7931A2",
    "arn": "arn:aws:iam::677005474693:role/platform-pipeline-apply",
    "accountId": "677005474693",
    "userName": "platform-pipeline-apply"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:43:43Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:02:56Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "CreateAccessKey",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "APN/1.0 HashiCorp/1.0 Terraform/1.9.6 (+https://www.terraform.io) terraform-provider-aws/5.73.0 (+https://registry.terraform.io/providers/hashicorp/aws) m/C aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/iam#1.37.2",
 "requestParameters": {
  "userName": "svc-artifact-sync"
 },
 "responseElements": {
  "accessKey": {
   "userName": "svc-artifact-sync",
   "accessKeyId": "AKIAQ7MB4XN2SEXAMPLE",
   "status": "Active",
   "createDate": "Jan 1, 2026 8:02:56 AM"
  }
 },
 "requestID": "63c8d7fd-bcd5-4535-88ef-05b89afb112d",
 "eventID": "ff6971c3-3241-4882-aad3-70f3640e9d5c",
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

=== r7pa20  index 17  2026-01-01T08:03:07.159Z  vendor=AWS CloudTrail  severity=high
description: svc-artifact-sync called GetCallerIdentity
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA2DFEFAC00B268FCB8",
  "arn": "arn:aws:iam::677005474693:user/svc-artifact-sync",
  "accountId": "677005474693",
  "accessKeyId": "AKIAQ7MB4XN2SEXAMPLE",
  "userName": "svc-artifact-sync"
 },
 "eventTime": "2026-01-01T08:03:07Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "8c391128-c267-4873-b1e6-d2b6028272f5",
 "eventID": "bb6062fb-461c-4d5a-bfa4-3ae5256e0bbc",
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

=== r7pa16  index 18  2026-01-01T08:03:16.709Z  vendor=AWS CloudTrail  severity=medium
description: iam-inventory-reader (nightly-inventory) called ListInstanceProfiles
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROACA5EEAE7FAB252690:nightly-inventory",
  "arn": "arn:aws:sts::677005474693:assumed-role/iam-inventory-reader/nightly-inventory",
  "accountId": "677005474693",
  "accessKeyId": "ASIAR5JN2VC8YEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROACA5EEAE7FAB252690",
    "arn": "arn:aws:iam::677005474693:role/iam-inventory-reader",
    "accountId": "677005474693",
    "userName": "iam-inventory-reader"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:51:57Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:03:16Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListInstanceProfiles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.1.109-118.189.amzn2023.x86_64 md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard Botocore/1.35.36",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "581e6d20-b96d-4506-a58f-6ec9da98db16",
 "eventID": "ae1728b9-8fbe-4482-8e59-b4e1d47f6c3f",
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

=== r7pa00  index 19  2026-01-01T08:03:26.128Z  vendor=ServiceNow ITSM  severity=informational
description: Ticket CHG0064102 (Implement): Weekly golden image bake: build runner launches one builder instance as svc-ami-bake, instance profile ami-bake-instance, terminated after the image is registered
servicenow
{
 "result": {
  "sys_id": "5f2958efb205d570b450be3805b4d0bf",
  "number": "CHG0064102",
  "sys_class_name": "change_request",
  "state": "-1",
  "active": "true",
  "short_description": "Weekly golden image bake: build runner launches one builder instance as svc-ami-bake, instance profile ami-bake-instance, terminated after the image is registered",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/36b43672192853873b09ce2aabf3f176",
   "value": "36b43672192853873b09ce2aabf3f176"
  },
  "sys_updated_on": "2026-01-01 08:03:26",
  "sys_updated_by": "system",
  "sys_mod_count": "2",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}

=== r7pa01  index 20  2026-01-01T08:03:37.721Z  vendor=AWS CloudTrail  severity=medium
description: svc-ami-bake called RunInstances
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:03:37Z",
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
  "groupSet": {
   "items": [
    {
     "groupId": "sg-0d52a7c9e41b6f380"
    }
   ]
  },
  "userData": "<sensitiveDataRemoved>",
  "instanceType": "t3.medium",
  "subnetId": "subnet-0b61d4e8a27c935f1",
  "monitoring": {
   "enabled": false
  },
  "disableApiTermination": false,
  "iamInstanceProfile": {
   "arn": "arn:aws:iam::677005474693:instance-profile/ami-bake-instance"
  }
 },
 "responseElements": {
  "requestId": "16063ea3-d5b7-45cf-83ec-07ea40a19627",
  "reservationId": "r-bbaf4f0188108a0c5",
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
 "requestID": "18d57213-b8ef-409c-a9d9-1386f703d35b",
 "eventID": "bd18a863-1d72-4ac3-bf64-20bad09edd07",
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

=== r7pa02  index 21  2026-01-01T08:03:49.722Z  vendor=AWS CloudTrail  severity=low
description: ec2.amazonaws.com called AssumeRole
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:03:49Z",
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
   "expiration": "Jan 1, 2026 9:03:49 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA0DFE2F56E8762E472:i-04c9e2b7a1f63d80e",
   "arn": "arn:aws:sts::677005474693:assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e"
  }
 },
 "requestID": "432957d2-3ba4-49ea-bb3b-4ef222617b78",
 "eventID": "8d2970a6-3fa9-43be-b07e-f66158a83efb",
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

=== r7pa03  index 23  2026-01-01T08:04:10.633Z  vendor=AWS CloudTrail  severity=low
description: ami-bake-instance (i-04c9e2b7a1f63d80e) called GetCallerIdentity
aws_cloudtrail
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
    "creationDate": "2026-01-01T08:03:49Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:04:10Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.31",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "536c640c-b93e-4151-93a9-dced9b2937c6",
 "eventID": "d077e72b-0699-4dfa-9050-c7e99492f654",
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

=== r7pa17  index 24  2026-01-01T08:04:20.408Z  vendor=AWS CloudTrail  severity=low
description: ami-bake-instance (i-04c9e2b7a1f63d80e) called GetRole
aws_cloudtrail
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
    "creationDate": "2026-01-01T08:03:49Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:04:20Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "GetRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#iam.get-role",
 "requestParameters": {
  "roleName": "ami-bake-instance"
 },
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
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa18  index 25  2026-01-01T08:04:31.492Z  vendor=AWS CloudTrail  severity=medium
description: svc-ami-bake called TerminateInstances
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:04:31Z",
 "eventSource": "ec2.amazonaws.com",
 "eventName": "TerminateInstances",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "instancesSet": {
   "items": [
    {
     "instanceId": "i-04c9e2b7a1f63d80e"
    }
   ]
  }
 },
 "responseElements": {
  "instancesSet": {
   "items": [
    {
     "instanceId": "i-04c9e2b7a1f63d80e",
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
 "requestID": "2e045c10-da2d-4a1e-b783-b8b10ed2117b",
 "eventID": "3680c9e4-3ac9-4f35-96d3-e065d449502c",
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

=== r7pa04  index 26  2026-01-01T08:04:41.754Z  vendor=AWS CloudTrail  severity=low
description: svc-ami-bake called GetCallerIdentity
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:04:41Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "13b9d241-4bf1-41b8-8c9d-60700dae022e",
 "eventID": "6df0295c-14bd-444e-a46c-801e13888a72",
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

=== r7pa05  index 27  2026-01-01T08:04:51.149Z  vendor=AWS CloudTrail  severity=low
description: svc-ami-bake called ListUsers
aws_cloudtrail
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
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListUsers",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-users",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "628724c9-8109-409e-a971-ec152bb2f150",
 "eventID": "7e7835be-819a-4a2c-86e7-6f8597e80fb6",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "errorCode": "AccessDenied",
 "errorMessage": "User: arn:aws:iam::677005474693:user/svc-ami-bake is not authorized to perform: iam:ListUsers because no identity-based policy allows the iam:ListUsers action",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa06  index 28  2026-01-01T08:05:02.614Z  vendor=AWS CloudTrail  severity=medium
description: svc-ami-bake called ListRoles
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:05:02Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListRoles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-roles",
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
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}

=== r7pa07  index 29  2026-01-01T08:05:11.927Z  vendor=AWS CloudTrail  severity=medium
description: svc-ami-bake called ListInstanceProfiles
aws_cloudtrail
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
 "eventName": "ListInstanceProfiles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-instance-profiles",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "b8ac7e2f-e72e-4333-83b5-3e51126f10f0",
 "eventID": "61c40a6b-2b48-402b-968b-82ec04b406c8",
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

=== r7pa21  index 30  2026-01-01T08:05:24.323Z  vendor=AWS CloudTrail  severity=low
description: svc-ami-bake called GetRole
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:05:24Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "GetRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.get-role",
 "requestParameters": {
  "roleName": "platform-admin-automation"
 },
 "responseElements": null,
 "requestID": "feddb97d-c79f-4e54-975b-f60b9d6203bf",
 "eventID": "90d5dd83-14ee-4451-af72-3d087e490a0b",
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

=== r7pa22  index 31  2026-01-01T08:05:35.464Z  vendor=AWS CloudTrail  severity=low
description: svc-ami-bake called ListAttachedRolePolicies
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:05:35Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListAttachedRolePolicies",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-attached-role-policies",
 "requestParameters": {
  "roleName": "platform-admin-automation"
 },
 "responseElements": null,
 "requestID": "774f7150-1ac9-4bd5-a9ae-e4751c994a0d",
 "eventID": "160aa871-fec9-4e69-9557-a9b26ce9d520",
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

=== r7pa08  index 32  2026-01-01T08:05:45.454Z  vendor=AWS GuardDuty  severity=low  alert
description: Alert: Discovery:IAMUser/AnomalousBehavior
aws_guardduty
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "947756ea0ef58d6df5ae0d98bd52a248",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/947756ea0ef58d6df5ae0d98bd52a248",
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
    "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-instance-profiles",
    "remoteIpDetails": {
     "ipAddressV4": "192.0.2.192",
     "organization": {
      "asn": "12849",
      "asnOrg": "HOT-NET INTERNET SERVICES LTD.",
      "isp": "hot-net internet services ltd.",
      "org": "hot-net internet services ltd."
     },
     "country": {
      "countryName": "Israel",
      "countryCode": "IL"
     },
     "city": {
      "cityName": "Tel Aviv"
     },
     "geoLocation": {
      "lat": 32.0809,
      "lon": 34.7806
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:05:11.927Z",
  "eventLastSeen": "2026-01-01T08:05:11.927Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:05:45.454Z",
 "updatedAt": "2026-01-01T08:05:45.454Z",
 "title": "An API commonly used to discover resources was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Discovery (anomalous behavior)."
}

=== r7pa09  index 34  2026-01-01T08:06:07.654Z  vendor=AWS CloudTrail  severity=medium
description: svc-ami-bake called RunInstances
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:06:07Z",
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
  "groupSet": {
   "items": [
    {
     "groupId": "sg-0d52a7c9e41b6f380"
    }
   ]
  },
  "userData": "<sensitiveDataRemoved>",
  "instanceType": "t3.micro",
  "subnetId": "subnet-0b61d4e8a27c935f1",
  "monitoring": {
   "enabled": false
  },
  "disableApiTermination": false,
  "iamInstanceProfile": {
   "arn": "arn:aws:iam::677005474693:instance-profile/platform-admin-automation"
  }
 },
 "responseElements": {
  "requestId": "bd6c1329-e419-4187-a542-98da8eaa717a",
  "reservationId": "r-c1412770d738d3f11",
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
 "requestID": "6fdf85c3-8fb8-4807-a0dd-c3da71350514",
 "eventID": "b238c594-e616-44d2-bfd3-85e1afbf1995",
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

=== r7pa10  index 38  2026-01-01T08:06:39.015Z  vendor=AWS CloudTrail  severity=low
description: ec2.amazonaws.com called AssumeRole
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:06:39Z",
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
   "expiration": "Jan 1, 2026 9:06:39 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA04FB8B756D31FA059:i-0a7d3f91c2e84b6d5",
   "arn": "arn:aws:sts::677005474693:assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5"
  }
 },
 "requestID": "d5e2c56e-450f-493c-862e-0676e69817ba",
 "eventID": "e0eac6e2-3912-4973-88d4-589d54f3e099",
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

=== r7pa11  index 39  2026-01-01T08:06:48.956Z  vendor=AWS CloudTrail  severity=high
description: platform-admin-automation (i-0a7d3f91c2e84b6d5) called AttachUserPolicy
aws_cloudtrail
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
    "creationDate": "2026-01-01T08:06:39Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:06:48Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "AttachUserPolicy",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#iam.attach-user-policy",
 "requestParameters": {
  "userName": "svc-ami-bake",
  "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
 },
 "responseElements": null,
 "requestID": "8aa1e91c-3699-423d-80bf-4f36f56d6edb",
 "eventID": "b7f884b3-9689-49c8-a2be-0df7e810fab0",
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

=== r7pa13  index 40  2026-01-01T08:06:59.152Z  vendor=AWS CloudTrail  severity=medium
description: svc-ami-bake called TerminateInstances
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:06:59Z",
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
 "requestID": "9f0e14cc-b991-48db-96fd-efc66055fc21",
 "eventID": "b7b14a75-d34c-47b4-ad51-d36a9ea25c11",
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

=== r7pa12  index 41  2026-01-01T08:07:09.581Z  vendor=AWS GuardDuty  severity=medium  alert
description: Alert: PrivilegeEscalation:IAMUser/AnomalousBehavior
aws_guardduty
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "2515b5a79ec61fdf59229716f76f3d5d",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/2515b5a79ec61fdf59229716f76f3d5d",
 "type": "PrivilegeEscalation:IAMUser/AnomalousBehavior",
 "resource": {
  "resourceType": "AccessKey",
  "accessKeyDetails": {
   "accessKeyId": "ASIAT6QX9LB2NEXAMPLE",
   "principalId": "AROA04FB8B756D31FA059:i-0a7d3f91c2e84b6d5",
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
    "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#iam.attach-user-policy",
    "remoteIpDetails": {
     "ipAddressV4": "198.51.100.61",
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
  "eventFirstSeen": "2026-01-01T08:06:48.956Z",
  "eventLastSeen": "2026-01-01T08:06:48.956Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:07:09.581Z",
 "updatedAt": "2026-01-01T08:07:09.581Z",
 "title": "An API commonly used to obtain high-level permissions to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as PrivilegeEscalation (anomalous behavior)."
}

=== r7pa14  index 43  2026-01-01T08:07:18.875Z  vendor=AWS CloudTrail  severity=high
description: svc-ami-bake called CreateAccessKey
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:07:18Z",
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
   "createDate": "Jan 1, 2026 8:07:18 AM"
  }
 },
 "requestID": "470f4ea0-5a2c-49e4-a690-2a19e88bdf8f",
 "eventID": "b282fb16-2ee4-415a-b02f-e9470dc30fae",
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

=== r7pa15  index 44  2026-01-01T08:07:28.847Z  vendor=AWS CloudTrail  severity=high
description: ops-breakglass called GetCallerIdentity
aws_cloudtrail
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
 "eventTime": "2026-01-01T08:07:28Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.177",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "dc0a558e-4484-4a93-a89a-069e6e186044",
 "eventID": "8f67770a-56f6-4146-99e4-6bda4e44c00e",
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

Authored times (the single-player feed re-times them per session).

| Row | Time | Source | Operation | Caller | Address |
|---|---|---|---|---|---|
| r7pv00 | 2026-11-24 13:10:00 | ServiceNow | change_request CHG0064087 | | |
| r7pv01 | 2026-11-24T13:20:00Z | CloudTrail us-east-1 | CreatePolicyVersion | AssumedRole assumed-role/terraform-apply/pipeline-9140 ASIAH2PV6MK9DEXAMPLE | 172.16.10.15 |
| r7pv02 | 2026-11-26T13:20:00Z | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv03 | 2026-11-26T13:20:36Z | CloudTrail us-east-1 | CreateUser (AccessDenied) | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv04 | 2026-11-26T13:21:12Z | CloudTrail us-east-1 | ListAttachedUserPolicies | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv05 | 2026-11-26T13:21:36Z | CloudTrail us-east-1 | GetPolicy | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv06 | 2026-11-26T13:21:54Z | CloudTrail us-east-1 | ListPolicyVersions | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv07 | 2026-11-26T13:24:00Z | CloudTrail us-east-1 | CreatePolicyVersion | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv08 | 2026-11-26T13:25:30.000Z (activity 2026-11-26T13:24:00.000Z) | GuardDuty us-east-1 | PrivilegeEscalation:IAMUser/AnomalousBehavior, api CreatePolicyVersion, severity 5 | AIDA51188BA1E983D27F8 AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv09 | 2026-11-26T13:27:00Z | CloudTrail us-east-1 | CreateUser | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv10 | 2026-11-26T13:27:18Z | CloudTrail us-east-1 | AttachUserPolicy | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv11 | 2026-11-26T13:27:36Z | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 |
| r7pv12 | 2026-11-26T14:15:00Z | CloudTrail us-east-1 | ListBuckets | IAMUser user/svc-etl-archive AKIAZ9LT4QB6XEXAMPLE | 192.0.2.238 |

## Appendix D: the team story on quantumbank (home region eu-central-2), one line per rendered record

Authored times. IAM records are in us-east-1, regional services and GuardDuty in the home region.

| Row | Time | Source | Operation | Caller | Address |
|---|---|---|---|---|---|
| r7pa19 | 2026-11-25T01:30:00Z | CloudTrail us-east-1 | CreateAccessKey | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 |
| r7pa20 | 2026-11-25T01:36:00Z | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.100.1.27 |
| r7pa16 | 2026-11-25T23:20:00Z | CloudTrail us-east-1 | ListInstanceProfiles | AssumedRole assumed-role/iam-inventory-reader/nightly-inventory ASIAR5JN2VC8YEXAMPLE | 198.51.100.61 |
| r7pa00 |  | ServiceNow | change_request CHG0064102 | | |
| r7pa01 | 2026-11-26T00:40:00Z | CloudTrail eu-central-2 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 |
| r7pa02 | 2026-11-26T00:40:24Z | CloudTrail eu-central-2 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa03 | 2026-11-26T00:43:00Z | CloudTrail eu-central-2 | GetCallerIdentity | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 10.100.1.31 |
| r7pa17 | 2026-11-26T00:43:30Z | CloudTrail us-east-1 | GetRole | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 198.51.100.61 |
| r7pa18 | 2026-11-26T01:09:00Z | CloudTrail eu-central-2 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 |
| r7pa04 | 2026-11-27T02:40:00Z | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa05 | 2026-11-27T02:40:24Z | CloudTrail us-east-1 | ListUsers (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa06 | 2026-11-27T02:40:54Z | CloudTrail us-east-1 | ListRoles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa07 | 2026-11-27T02:41:18Z | CloudTrail us-east-1 | ListInstanceProfiles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa21 | 2026-11-27T02:42:06Z | CloudTrail us-east-1 | GetRole | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa22 | 2026-11-27T02:42:30Z | CloudTrail us-east-1 | ListAttachedRolePolicies | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa08 | 2026-11-27T02:44:30.000Z (activity 2026-11-27T02:41:18.000Z) | GuardDuty eu-central-2 | Discovery:IAMUser/AnomalousBehavior, api ListInstanceProfiles, severity 2 | AIDA7602D11CAF873623D AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa09 | 2026-11-27T02:46:00Z | CloudTrail eu-central-2 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa10 | 2026-11-27T02:46:24Z | CloudTrail eu-central-2 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa11 | 2026-11-27T02:49:00Z | CloudTrail us-east-1 | AttachUserPolicy | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 |
| r7pa13 | 2026-11-27T02:52:00Z | CloudTrail eu-central-2 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa12 | 2026-11-27T02:53:00.000Z (activity 2026-11-27T02:49:00.000Z) | GuardDuty eu-central-2 | PrivilegeEscalation:IAMUser/AnomalousBehavior, api AttachUserPolicy, severity 5 | AROAB478A82FBD34043C8:i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 |
| r7pa14 | 2026-11-27T02:54:00Z | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 |
| r7pa15 | 2026-11-27T03:11:00Z | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.249 |
