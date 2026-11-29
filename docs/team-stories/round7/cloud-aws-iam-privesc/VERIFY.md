# AWS IAM privilege escalation: verification

Stories: `cloud-aws-iam-privesc-passrole-instance` (team) and `cloud-aws-iam-privesc-policy-version` (solo).
Sources S1 ... S42 are in `evidence.json`. The rows as a trainee reads them are in Appendix B, produced by
building the team timeline with the story pinned (`buildTeamTimeline("rocketstack", "hard", "qa-cloud-aws-iam-privesc-passrole-instance", <team id>)`,
the seed of the QA pack, so row numbers compare with the testers' feed) and passing each story row through the native
renderer the feed uses (`nativeView`).

This document describes the story after two QA rounds on 2026-11-29 (five blind testers each). The first round's
findings and the re-test's findings each have a section below with what was done.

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

### Rows added in the re-test round (level 1)

| Row | Operation | Would this source record it, and in this form? |
|---|---|---|
| r7pa23 | `CreateImage` | A management write event of EC2. Request `instanceId`, `name` (the two required parameters, S40); response `imageId` (S40). EC2 records print request parameters in lower camel case (S12, S16), and only the parameters the caller passed (S42). `requestId` in the response and the block device mapping are left out (`unverified`) |
| r7pa24, r7pa26 | `GetCallerIdentity` | As S15: null request and response, read-only. The CLI's client string on macOS follows a published record of the same CLI build (S39) |
| r7pa25, r7pa27 | `ListAttachedUserPolicies` | Request `userName` (as the twin's r7pv04); the refused call carries `errorCode` `AccessDenied` and IAM's message (S30); a read-only call logs no response |
| r7pa28 | GuardDuty `Persistence:IAMUser/AnomalousBehavior` | S3: the type exists, default severity Medium, `CreateAccessKey` named as an example API. Same finding form as the other two (S33, S34) |
| r7pa29 | `ListSecrets` | A management read event of Secrets Manager; rendered with a null request (no filter passed) and no response. The null request is the repository card's form, not confirmed by a published record (`unverified`) |
| r7pa30, r7pa31 | `GetSecretValue` | S39: request `secretId`, `responseElements` null, `readOnly` true, a management event |
| r7pa00 | `change_request` | Fields of the Table API record the repository card lists: `type`, `approval`, `assignment_group`, `requested_by`, `start_date`, `end_date`, `opened_at`, `description` |

## Level 2: the logs as a story (team)

Read from Appendix B, top to bottom, as each role would. This section describes the story after the re-test round.

**Can a Tier-1 find the first sign without knowing the answer, and is the look-alike a real trap?** The first alert is
the GuardDuty Discovery finding (Low) on the build key. Before it the feed shows the same key launching an instance,
registering an image and ending the instance under an approved change, a key being made for another user, and the
same key calling from the office. None of the look-alikes differs from its attack twin in fields or severity. In the
console fields the attack rows and the look-alike rows of `svc-ami-bake` both carry the user and an address; the
address is the difference. The Discovery finding now places its address on a hosting network abroad (France, OVH SAS
in the rocketstack render), no longer on the office's carrier and city.

**Can every step of the kill chain be proven from the rows, and do the pivots match?** Yes; the round test asserts
each one on all three companies: the profile in the launch request is the profile of the response; EC2 assumes that
profile's role with the instance id as session name; the key in that `AssumeRole` response signs the session's two
rows and is the key of the PrivilegeEscalation finding; the session's creation time is the `AssumeRole` time; the
policy is attached to the user that launched the instance; `ListAttachedUserPolicies` is refused before the grant and
answered after it; the key in the `CreateAccessKey` response signs the last four rows; each finding names a key, an
address, an API and a user agent that one CloudTrail row shows together, and dates its activity at that row's time.

**Is the order physically possible?** A credential is used only after the row that mints it (both instance sessions,
the rotated key, the planted key). The instance's session speaks only after EC2 assumed the role. The image is
registered while the builder still exists. Each finding is created after its call. The feed's pace is the engine's
(STORY.md section 3): the instance's first call comes about 45 seconds after the launch (43 s in Appendix B, was 44 s
to the grant and 22 s on the bake before this round; the bake's builder now speaks 34 s after its launch).

**Does any row contradict another?** No address changes within a session. The NAT address is the same on the
pipeline's, the inventory's, the bake instance's and the launched instance's IAM calls, in the change plan and in the
finding. The office egress on r7pa24 is the address the company's own office rows show. IAM records are in us-east-1,
EC2, STS, Secrets Manager and GuardDuty in the company's home region (Appendix D, quantumbank, eu-central-2). One
intruder address has one place in both findings that name it.

**Is there a step the story text claims that no row shows?** The texts were reduced to what the rows show. How the key
was copied is not claimed: r7pa24 shows that a copy was in use at the office and the explanation says no more.

**Would the real product raise these alerts, with this wording?** The three finding types and their one-line
statements are the vendor's (S3); S3 names `CreateAccessKey` as an example API of the Persistence type, and gives
Medium as its default severity. That the model would fire on exactly these calls remains a judgement (`unverified`).
No anomaly detail is printed: no published finding record with those fields was found.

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

## QA round of 2026-11-29 (first run): every tester finding and its outcome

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

## QA re-test of 2026-11-29 (second run): every finding and its outcome

Report: `research/scenario-qa/QA-REPORT-aws-passrole-instance-retest.md`; pack and tester outputs in
`C:\dev\soc-qa\aws-passrole-r2\`. Each finding was treated as a claim and checked.

| # | Finding | Outcome |
|---|---|---|
| N1 | GuardDuty placed the intruder's addresses on the office's provider, city and coordinates | Confirmed. Cause: an address no row placed fell back to the head office (the fix of the first round filled every finding's place). Fixed by stating the place on the row for the outside callers of AWS rounds 6 and 7 (`placeOutsideCallers`, one place per address, hosting networks outside the head-office countries). The office and the NAT address keep theirs. The module's fallback for an address that no story places is unchanged (it is right for a company's own people) |
| N2 | Story CloudTrail rows had no user in the console fields; background rows shared one short client string | Confirmed, two causes. Authoring: the emitter leaves the row's user empty and the companies' own rows are written with one; round 7 IAM users that are workloads now carry it. Engine: a record with no authored client took one fixed string; a caller now has its own client (a person the CLI on a laptop with the command token, a workload the Python SDK), in the forms of botocore `useragent.py`, awscli `clidriver.py` and a published record (S37 to S39) |
| N3 | The intruder goes silent after gaining admin | Fixed: the planted key lists the secrets and reads two (`ListSecrets`, `GetSecretValue`), from its own address |
| N4 | Launch to first call too fast; the bake never registers an image | The bake now calls `CreateImage` (request `instanceId`, `name`; response `imageId`: S40 for the parameters, S12 and S16 for the way EC2 records print them). More rows stand between a launch and the instance's first call. The pace itself is the engine's (STORY.md section 3) |
| N5 | The change's title was a checklist; no window, approval or creator | Fixed for every change request of round 7 and for the rotation change of round 6: a title, and the plan fields the companies' own change records carry (type, approval, assignment group, requester, window, opened) with the plan in `description` |
| N6 | Nothing says the shared address is the VPC's egress | The bake's change plan names the build VPC NAT gateway and its Elastic IP. No CMDB class for a NAT gateway was verified, so no CI record was invented |
| N7 | Office LAN and build subnet share 172.16.10.0/24 | Not fixed here: the company profile's subnets, not this story |
| N8 | Findings seconds after the call; no Persistence finding; no anomaly detail | The Persistence finding was added: S3 lists the type with `CreateAccessKey` as an example, default severity Medium. The delay is the engine's pace. Anomaly detail stays out: no published record of its fields |
| N9 | `GetCallerIdentity` high on two rows and low on two | Fixed: low on all six rows; the round test asserts one severity for the call |
| N10 | No entry point | One row (r7pa24) shows the build key in use from the office with a laptop's CLI before the intrusion. No source the three companies share would show the copying itself, so nothing more is claimed |

Rejected or limited, with the reason:

- A source-control audit row for the leak (considered for N10) was rejected: only one of the three host companies has
  that source in its feed.
- `DescribeInstances` / `DescribeInstanceStatus` polling rows (considered for N4) were left out: their CloudTrail
  request form was not read in a source.
- The image name carries a week number, not a date: the feed re-times the story and a date inside a name would not move.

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

Each block is one feed row of the story (32 rows): its id, its place and time in the feed, severity, the expected verdict
and technique, the feed's own line, the console fields that name a user and an address, then the native record the row
opens to. Times are the session's (the engine re-times the story), outside addresses are the session's draw.

### r7pa00 · row 15 · T+2:37 · ServiceNow ITSM · informational · benign 
Ticket CHG0064102 (Implement): Weekly golden image bake, platform build
console: user_email=t.levy@rocketstack.io src_ip=-
```json
{
 "result": {
  "sys_id": "5f2958efb205d570b450be3805b4d0bf",
  "number": "CHG0064102",
  "sys_class_name": "change_request",
  "state": "-1",
  "active": "true",
  "short_description": "Weekly golden image bake, platform build",
  "description": "Weekly rebuild of the golden machine image. The build runner starts one builder instance in the build subnet with the bake's own instance profile, the bake script hardens and updates it, the runner registers the image and removes the builder. Network: the build subnet is private; EC2 and STS are reached through the VPC endpoints, and services with no endpoint in the VPC (IAM) through the build VPC NAT gateway, Elastic IP 198.51.100.61. Back-out: keep last week's image as the launch default.",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "approval": "approved",
  "assignment_group": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user_group/9d3b135f939e466003d68c14d14ba252",
   "value": "9d3b135f939e466003d68c14d14ba252"
  },
  "type": "standard",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/4ce51e1ff46feebe68d2361210a75d18",
   "value": "4ce51e1ff46feebe68d2361210a75d18"
  },
  "start_date": "2026-01-01 07:52:37",
  "end_date": "2026-01-01 08:03:55",
  "opened_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/4ce51e1ff46feebe68d2361210a75d18",
   "value": "4ce51e1ff46feebe68d2361210a75d18"
  },
  "opened_at": "2025-12-30 08:02:37",
  "sys_created_on": "2025-12-30 08:02:37",
  "sys_created_by": "t.levy",
  "sys_updated_on": "2026-01-01 08:02:37",
  "sys_updated_by": "t.levy",
  "sys_mod_count": "2",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}
```

### r7pa01 · row 16 · T+2:47 · AWS CloudTrail · medium · benign 
svc-ami-bake called RunInstances
console: user_email=svc-ami-bake@rocketstack.io src_ip=172.16.10.27
```json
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
 "eventTime": "2026-01-01T08:02:47Z",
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
  "requestId": "28d2383a-b9bc-49da-b1c8-3c47f89ce4e4",
  "reservationId": "r-9be36e2947b2d43f8",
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
 "requestID": "d91ff697-c80a-4d44-b089-1f18d0bb7611",
 "eventID": "ccf627a0-2deb-422c-96b9-58767297f431",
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
```

### r7pa02 · row 17 · T+2:58 · AWS CloudTrail · low · benign 
ec2.amazonaws.com called AssumeRole
console: user_email=- src_ip=-
```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:02:58Z",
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
   "expiration": "Jan 1, 2026 9:02:58 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA0DFE2F56E8762E472:i-04c9e2b7a1f63d80e",
   "arn": "arn:aws:sts::677005474693:assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e"
  }
 },
 "requestID": "1a174ba4-ef6b-4a2c-acdb-acce7a60fa4a",
 "eventID": "0f625983-8fdf-45e3-939d-6644058aeea4",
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
```

### r7pa16 · row 18 · T+3:09 · AWS CloudTrail · medium · benign 
iam-inventory-reader (nightly-inventory) called ListInstanceProfiles
console: user_email=- src_ip=198.51.100.61
```json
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
 "eventTime": "2026-01-01T08:03:09Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListInstanceProfiles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.1.109-118.189.amzn2023.x86_64 md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard Botocore/1.35.36",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "88ef553b-050a-4c4f-b877-e43867b0d60a",
 "eventID": "e468a769-05b5-41fe-bb06-66f6360f39b4",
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
```

### r7pa03 · row 19 · T+3:21 · AWS CloudTrail · low · benign 
ami-bake-instance (i-04c9e2b7a1f63d80e) called GetCallerIdentity
console: user_email=- src_ip=172.16.10.31
```json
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
    "creationDate": "2026-01-01T08:02:58Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:03:21Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.31",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "d53e4c37-d37a-40a5-aa71-971f7db64d5c",
 "eventID": "7c866f8b-d300-40aa-8b43-4e9c493b1f94",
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
```

### r7pa17 · row 20 · T+3:32 · AWS CloudTrail · low · benign 
ami-bake-instance (i-04c9e2b7a1f63d80e) called GetRole
console: user_email=- src_ip=198.51.100.61
```json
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
    "creationDate": "2026-01-01T08:02:58Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:03:31Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "GetRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#iam.get-role",
 "requestParameters": {
  "roleName": "ami-bake-instance"
 },
 "responseElements": null,
 "requestID": "203fd972-72d7-4b29-9c01-5ce058fa17aa",
 "eventID": "350befdc-da33-4ee6-b78c-e45af1d602f8",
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
```

### r7pa23 · row 21 · T+3:43 · AWS CloudTrail · medium · benign 
svc-ami-bake called CreateImage
console: user_email=svc-ami-bake@rocketstack.io src_ip=172.16.10.27
```json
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
 "eventTime": "2026-01-01T08:03:42Z",
 "eventSource": "ec2.amazonaws.com",
 "eventName": "CreateImage",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "instanceId": "i-04c9e2b7a1f63d80e",
  "name": "golden-base-w48"
 },
 "responseElements": {
  "imageId": "ami-0f4a7c2e91d53b680"
 },
 "requestID": "34646d95-11d4-4c86-8b7c-b3be6ed8dd6d",
 "eventID": "5306d5ed-7f99-4cb7-81ad-3a419c3403e1",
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
```

### r7pa18 · row 22 · T+3:54 · AWS CloudTrail · medium · benign 
svc-ami-bake called TerminateInstances
console: user_email=svc-ami-bake@rocketstack.io src_ip=172.16.10.27
```json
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
 "eventTime": "2026-01-01T08:03:53Z",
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
 "requestID": "ad31b048-2dae-4958-beb7-ad7125463608",
 "eventID": "225cdd03-d0e8-4511-ac2e-5623f2cb9b13",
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
```

### r7pa19 · row 23 · T+4:05 · AWS CloudTrail · high · benign 
platform-pipeline-apply (pipeline-7733) called CreateAccessKey
console: user_email=- src_ip=198.51.100.61
```json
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
 "eventTime": "2026-01-01T08:04:05Z",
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
   "createDate": "Jan 1, 2026 8:04:05 AM"
  }
 },
 "requestID": "38fad950-6f0f-40ec-bd12-2bad65c66ade",
 "eventID": "0d33a72a-3285-4eea-a4e8-2c727df360cb",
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
```

### r7pa20 · row 24 · T+4:15 · AWS CloudTrail · low · benign 
svc-artifact-sync called GetCallerIdentity
console: user_email=svc-artifact-sync@rocketstack.io src_ip=172.16.10.27
```json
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
 "eventTime": "2026-01-01T08:04:14Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "4583f94d-d516-4f4e-86fa-c3bd5dd0132b",
 "eventID": "f2d7cfd1-7073-4953-9e11-d2181d397bde",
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
```

### r7pa24 · row 26 · T+4:36 · AWS CloudTrail · low · benign 
svc-ami-bake called GetCallerIdentity
console: user_email=svc-ami-bake@rocketstack.io src_ip=198.51.100.220
```json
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
 "eventTime": "2026-01-01T08:04:35Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.220",
 "userAgent": "aws-cli/2.17.60 md/awscrt#0.21.2 ua/2.0 os/macos#23.6.0 md/arch#arm64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "35c188ea-5db2-475e-a8a7-0b76d2e8df23",
 "eventID": "39b8c1e8-9f46-43a8-a292-078f27b12825",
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

### r7pa04 · row 27 · T+4:45 · AWS CloudTrail · low · tp T1078.004
svc-ami-bake called GetCallerIdentity
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:04:44Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "92b0dbe9-355f-4dcc-9132-d9eb8f13eb32",
 "eventID": "e3af2390-2fe8-4b51-b5e3-d16bb35f68ca",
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

### r7pa05 · row 28 · T+4:55 · AWS CloudTrail · low · tp T1087.004
svc-ami-bake called ListUsers
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:04:54Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListUsers",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-users",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "44f8373a-0350-4990-ac5c-df14eceb5883",
 "eventID": "adebad16-677c-4a42-97bb-c4cdfff656f1",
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
```

### r7pa06 · row 29 · T+5:06 · AWS CloudTrail · medium · tp T1087.004
svc-ami-bake called ListRoles
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:05:06Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListRoles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-roles",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "12d467b8-2af7-4adc-83ca-916e1d873064",
 "eventID": "8842d127-fd4c-4986-8c18-d31e526488aa",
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
```

### r7pa07 · row 30 · T+5:16 · AWS CloudTrail · medium · tp T1087.004
svc-ami-bake called ListInstanceProfiles
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:05:15Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListInstanceProfiles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-instance-profiles",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "cf34715a-21cd-467d-b5d2-dc757d74e21b",
 "eventID": "c2ca5d22-c0aa-4875-9a95-a6e999d9ea17",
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
```

### r7pa21 · row 31 · T+5:28 · AWS CloudTrail · low · tp T1069.003
svc-ami-bake called GetRole
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:05:28Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "GetRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.get-role",
 "requestParameters": {
  "roleName": "platform-admin-automation"
 },
 "responseElements": null,
 "requestID": "be59e115-3364-451f-be3d-6cdacacfdd1d",
 "eventID": "5332e26f-6136-498d-ae12-da19db29dd64",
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
```

### r7pa22 · row 32 · T+5:37 · AWS CloudTrail · low · tp T1069.003
svc-ami-bake called ListAttachedRolePolicies
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:05:37Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListAttachedRolePolicies",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-attached-role-policies",
 "requestParameters": {
  "roleName": "platform-admin-automation"
 },
 "responseElements": null,
 "requestID": "496e6b63-6168-4a78-8f28-f6e58f74de26",
 "eventID": "8abe1b70-29b7-4e9a-95d0-99b667507057",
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
```

### r7pa09 · row 33 · T+5:46 · AWS CloudTrail · medium · tp T1548.005
svc-ami-bake called RunInstances
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:05:46Z",
 "eventSource": "ec2.amazonaws.com",
 "eventName": "RunInstances",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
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
  "requestId": "90664615-2c23-4194-a9e3-9b95939cae91",
  "reservationId": "r-312edae4d371e63e4",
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
 "requestID": "b1b29866-d870-4634-960b-d274df61a655",
 "eventID": "8ad534bc-add9-49aa-b265-4bd4e8976a5f",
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
```

### r7pa10 · row 34 · T+5:57 · AWS CloudTrail · low · tp T1548.005
ec2.amazonaws.com called AssumeRole
console: user_email=- src_ip=-
```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:05:57Z",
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
   "expiration": "Jan 1, 2026 9:05:57 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA04FB8B756D31FA059:i-0a7d3f91c2e84b6d5",
   "arn": "arn:aws:sts::677005474693:assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5"
  }
 },
 "requestID": "39c5a6a2-ef8b-4e74-9ef7-91a6aca01145",
 "eventID": "707894ae-82af-43f9-8ac9-e31276119526",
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
```

### r7pa08 · row 35 · T+6:09 · AWS GuardDuty · low · tp T1087.004
Alert: Discovery:IAMUser/AnomalousBehavior
console: user_email=- src_ip=192.0.2.140
```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "cd3247c9305a91fbc58da4695c022461",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/cd3247c9305a91fbc58da4695c022461",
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
     "ipAddressV4": "192.0.2.140",
     "organization": {
      "asn": "16276",
      "asnOrg": "OVH SAS",
      "isp": "OVH SAS",
      "org": "OVH SAS"
     },
     "country": {
      "countryName": "France",
      "countryCode": "FR"
     },
     "city": {
      "cityName": "Paris"
     },
     "geoLocation": {
      "lat": 48.8534,
      "lon": 2.3488
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:05:15.560Z",
  "eventLastSeen": "2026-01-01T08:05:15.560Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:06:08.980Z",
 "updatedAt": "2026-01-01T08:06:08.980Z",
 "title": "An API commonly used to discover resources was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Discovery (anomalous behavior)."
}
```

### r7pa25 · row 36 · T+6:20 · AWS CloudTrail · low · tp T1069.003
svc-ami-bake called ListAttachedUserPolicies
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:06:19Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListAttachedUserPolicies",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-attached-user-policies",
 "requestParameters": {
  "userName": "svc-ami-bake"
 },
 "responseElements": null,
 "requestID": "c9196afe-b9b0-4121-86d4-a0bfd8631511",
 "eventID": "c8a2abd1-0540-499d-a7f5-62bb0713d0a2",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "errorCode": "AccessDenied",
 "errorMessage": "User: arn:aws:iam::677005474693:user/svc-ami-bake is not authorized to perform: iam:ListAttachedUserPolicies because no identity-based policy allows the iam:ListAttachedUserPolicies action",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "iam.amazonaws.com"
 }
}
```

### r7pa26 · row 37 · T+6:29 · AWS CloudTrail · low · tp T1078.004
platform-admin-automation (i-0a7d3f91c2e84b6d5) called GetCallerIdentity
console: user_email=- src_ip=172.16.10.44
```json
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
    "creationDate": "2026-01-01T08:05:57Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:06:28Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.44",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "489a920c-0238-4c3e-9e59-faf554a060d5",
 "eventID": "70ca2e25-c4f8-4bb0-81d1-b34243a23c3a",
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
```

### r7pa11 · row 38 · T+6:39 · AWS CloudTrail · high · tp T1098.003
platform-admin-automation (i-0a7d3f91c2e84b6d5) called AttachUserPolicy
console: user_email=- src_ip=198.51.100.61
```json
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
    "creationDate": "2026-01-01T08:05:57Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:06:38Z",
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
 "requestID": "542966c4-e7a5-4344-a76d-fbf8dd71eb0a",
 "eventID": "efd29a33-0bea-44ea-8f18-b63b47fd0009",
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
```

### r7pa27 · row 39 · T+6:50 · AWS CloudTrail · low · tp T1069.003
svc-ami-bake called ListAttachedUserPolicies
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:06:50Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListAttachedUserPolicies",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-attached-user-policies",
 "requestParameters": {
  "userName": "svc-ami-bake"
 },
 "responseElements": null,
 "requestID": "ef198ba4-05de-41e3-a0bb-178995ebb205",
 "eventID": "a25c9021-d97a-4b30-9ae7-d77d6250440a",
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
```

### r7pa13 · row 41 · T+7:11 · AWS CloudTrail · medium · tp T1578.003
svc-ami-bake called TerminateInstances
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:07:11Z",
 "eventSource": "ec2.amazonaws.com",
 "eventName": "TerminateInstances",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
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
 "requestID": "7743d461-9911-4f70-bb37-a875b523a02c",
 "eventID": "2080b6c7-5ca7-4b76-9d83-a53fa7ef39ee",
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
```

### r7pa12 · row 42 · T+7:24 · AWS GuardDuty · medium · tp T1098.003
Alert: PrivilegeEscalation:IAMUser/AnomalousBehavior
console: user_email=- src_ip=198.51.100.61
```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "14544887d4a45d56bf1877534e374a9b",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/14544887d4a45d56bf1877534e374a9b",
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
  "eventFirstSeen": "2026-01-01T08:06:38.729Z",
  "eventLastSeen": "2026-01-01T08:06:38.729Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:07:23.658Z",
 "updatedAt": "2026-01-01T08:07:23.658Z",
 "title": "An API commonly used to obtain high-level permissions to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as PrivilegeEscalation (anomalous behavior)."
}
```

### r7pa14 · row 43 · T+7:33 · AWS CloudTrail · high · tp T1098.001
svc-ami-bake called CreateAccessKey
console: user_email=svc-ami-bake@rocketstack.io src_ip=192.0.2.140
```json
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
 "eventTime": "2026-01-01T08:07:33Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "CreateAccessKey",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.140",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.create-access-key",
 "requestParameters": {
  "userName": "ops-breakglass"
 },
 "responseElements": {
  "accessKey": {
   "userName": "ops-breakglass",
   "accessKeyId": "AKIAE4WK7ZD9REXAMPLE",
   "status": "Active",
   "createDate": "Jan 1, 2026 8:07:33 AM"
  }
 },
 "requestID": "7575a0f3-8c09-4c30-a356-c4992abab4c9",
 "eventID": "1937e265-04df-4d7e-85d8-efd4b73f1dc6",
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
```

### r7pa28 · row 49 · T+8:15 · AWS GuardDuty · medium · tp T1098.001
Alert: Persistence:IAMUser/AnomalousBehavior
console: user_email=- src_ip=192.0.2.140
```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "1dd5620ba8998f36bea0bf5c3c70cb4a",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/1dd5620ba8998f36bea0bf5c3c70cb4a",
 "type": "Persistence:IAMUser/AnomalousBehavior",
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
    "api": "CreateAccessKey",
    "serviceName": "iam.amazonaws.com",
    "callerType": "Remote IP",
    "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.create-access-key",
    "remoteIpDetails": {
     "ipAddressV4": "192.0.2.140",
     "organization": {
      "asn": "16276",
      "asnOrg": "OVH SAS",
      "isp": "OVH SAS",
      "org": "OVH SAS"
     },
     "country": {
      "countryName": "France",
      "countryCode": "FR"
     },
     "city": {
      "cityName": "Paris"
     },
     "geoLocation": {
      "lat": 48.8534,
      "lon": 2.3488
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:07:33.352Z",
  "eventLastSeen": "2026-01-01T08:07:33.352Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:08:15.322Z",
 "updatedAt": "2026-01-01T08:08:15.322Z",
 "title": "An API commonly used to maintain unauthorized access to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Persistence (anomalous behavior)."
}
```

### r7pa15 · row 50 · T+8:25 · AWS CloudTrail · low · tp T1078.004
ops-breakglass called GetCallerIdentity
console: user_email=ops-breakglass@rocketstack.io src_ip=192.0.2.222
```json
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
 "eventTime": "2026-01-01T08:08:25Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.222",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "10efa9a8-e927-455a-bc28-ebb8a0232f26",
 "eventID": "359bf2d0-47af-4588-a3bf-52fc5084bf3f",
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

### r7pa29 · row 52 · T+8:46 · AWS CloudTrail · medium · tp T1555.006
ops-breakglass called ListSecrets
console: user_email=ops-breakglass@rocketstack.io src_ip=192.0.2.222
```json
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
 "eventTime": "2026-01-01T08:08:45Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "ListSecrets",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.222",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "ba4edf7c-dfa5-4fb0-9153-acc4b3cfd2f8",
 "eventID": "a51e8de4-3f6e-4c15-ac36-feeb07868f10",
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

### r7pa30 · row 54 · T+9:07 · AWS CloudTrail · high · tp T1555.006
ops-breakglass called GetSecretValue
console: user_email=ops-breakglass@rocketstack.io src_ip=192.0.2.222
```json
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
 "eventTime": "2026-01-01T08:09:06Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.222",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": {
  "secretId": "prod/billing/ledger-db-admin"
 },
 "responseElements": null,
 "requestID": "792a8f82-b4b2-4d31-bab6-ec2f1aa54422",
 "eventID": "f8d6f023-7d23-41be-8759-3d1ae632d258",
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

### r7pa31 · row 55 · T+9:19 · AWS CloudTrail · high · tp T1555.006
ops-breakglass called GetSecretValue
console: user_email=ops-breakglass@rocketstack.io src_ip=192.0.2.222
```json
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
 "eventTime": "2026-01-01T08:09:19Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.222",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": {
  "secretId": "prod/platform/artifact-signing-key"
 },
 "responseElements": null,
 "requestID": "2ad26013-0d09-43be-8f84-79809c2be84a",
 "eventID": "6843990b-1f9f-4010-9b3f-37dda4c288e6",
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

## Appendix C: the solo twin (rocketstack), one line per rendered record

Authored times (the single-player feed re-times them per session).

| Row | Time | Source | Operation | Caller | Address | Region |
|---|---|---|---|---|---|---|
| r7pv00 | 2026-11-24 13:10:00 | ServiceNow | change_request CHG0064087: Nightly ETL: read access to the curated orders bucket | | | |
| r7pv01 | 2026-11-24 13:20:00 | CloudTrail | CreatePolicyVersion | AssumedRole assumed-role/terraform-apply/pipeline-9140 ASIAH2PV6MK9DEXAMPLE | 172.16.10.15 | us-east-1 |
| r7pv02 | 2026-11-26 13:20:00 | CloudTrail | GetCallerIdentity | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv03 | 2026-11-26 13:20:36 | CloudTrail | CreateUser (AccessDenied) | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv04 | 2026-11-26 13:21:12 | CloudTrail | ListAttachedUserPolicies | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv05 | 2026-11-26 13:21:36 | CloudTrail | GetPolicy | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv06 | 2026-11-26 13:21:54 | CloudTrail | ListPolicyVersions | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv07 | 2026-11-26 13:24:00 | CloudTrail | CreatePolicyVersion | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv08 | 2026-11-26 13:25:30 | GuardDuty | PrivilegeEscalation:IAMUser/AnomalousBehavior (severity 5), api CreatePolicyVersion | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 (M247 EUROPE SRL, Netherlands) | us-east-1 |
| r7pv09 | 2026-11-26 13:27:00 | CloudTrail | CreateUser | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv10 | 2026-11-26 13:27:18 | CloudTrail | AttachUserPolicy | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv11 | 2026-11-26 13:27:36 | CloudTrail | CreateAccessKey | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.213 | us-east-1 |
| r7pv12 | 2026-11-26 14:15:00 | CloudTrail | ListBuckets | IAMUser svc-etl-archive AKIAZ9LT4QB6XEXAMPLE | 192.0.2.238 | us-east-1 |

## Appendix D: the team story on quantumbank (home region eu-central-2), one line per rendered record

Authored times. IAM records are in us-east-1, regional services and GuardDuty in the home region.

| Row | Time | Source | Operation | Caller | Address | Region |
|---|---|---|---|---|---|---|
| r7pa00 | 2026-11-26 00:30:00 | ServiceNow | change_request CHG0064102: Weekly golden image bake, platform build | | | |
| r7pa01 | 2026-11-26 00:40:00 | CloudTrail | RunInstances | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 | eu-central-2 |
| r7pa02 | 2026-11-26 00:40:24 | CloudTrail | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com | eu-central-2 |
| r7pa16 | 2026-11-26 00:41:24 | CloudTrail | ListInstanceProfiles | AssumedRole assumed-role/iam-inventory-reader/nightly-inventory ASIAR5JN2VC8YEXAMPLE | 198.51.100.61 | us-east-1 |
| r7pa03 | 2026-11-26 00:44:00 | CloudTrail | GetCallerIdentity | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 10.100.1.31 | eu-central-2 |
| r7pa17 | 2026-11-26 00:44:30 | CloudTrail | GetRole | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 198.51.100.61 | us-east-1 |
| r7pa23 | 2026-11-26 00:59:00 | CloudTrail | CreateImage | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 | eu-central-2 |
| r7pa18 | 2026-11-26 01:11:00 | CloudTrail | TerminateInstances | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 | eu-central-2 |
| r7pa19 | 2026-11-26 15:00:00 | CloudTrail | CreateAccessKey | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 | us-east-1 |
| r7pa20 | 2026-11-26 15:06:00 | CloudTrail | GetCallerIdentity | IAMUser svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.100.1.27 | eu-central-2 |
| r7pa24 | 2026-11-26 20:00:00 | CloudTrail | GetCallerIdentity | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 198.51.100.240 | eu-central-2 |
| r7pa04 | 2026-11-27 02:40:00 | CloudTrail | GetCallerIdentity | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | eu-central-2 |
| r7pa05 | 2026-11-27 02:40:24 | CloudTrail | ListUsers (AccessDenied) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa06 | 2026-11-27 02:40:54 | CloudTrail | ListRoles | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa07 | 2026-11-27 02:41:18 | CloudTrail | ListInstanceProfiles | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa21 | 2026-11-27 02:42:06 | CloudTrail | GetRole | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa22 | 2026-11-27 02:42:30 | CloudTrail | ListAttachedRolePolicies | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa09 | 2026-11-27 02:46:00 | CloudTrail | RunInstances | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | eu-central-2 |
| r7pa10 | 2026-11-27 02:46:24 | CloudTrail | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com | eu-central-2 |
| r7pa08 | 2026-11-27 02:47:12 | GuardDuty | Discovery:IAMUser/AnomalousBehavior (severity 2), api ListInstanceProfiles | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 (OVH SAS, France) | eu-central-2 |
| r7pa25 | 2026-11-27 02:47:36 | CloudTrail | ListAttachedUserPolicies (AccessDenied) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa26 | 2026-11-27 02:48:36 | CloudTrail | GetCallerIdentity | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 10.100.1.44 | eu-central-2 |
| r7pa11 | 2026-11-27 02:49:00 | CloudTrail | AttachUserPolicy | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 | us-east-1 |
| r7pa27 | 2026-11-27 02:50:00 | CloudTrail | ListAttachedUserPolicies | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa13 | 2026-11-27 02:52:00 | CloudTrail | TerminateInstances | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | eu-central-2 |
| r7pa12 | 2026-11-27 02:53:00 | GuardDuty | PrivilegeEscalation:IAMUser/AnomalousBehavior (severity 5), api AttachUserPolicy | AssumedRole platform-admin-automation ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 (AMAZON-02, Switzerland) | eu-central-2 |
| r7pa14 | 2026-11-27 02:54:00 | CloudTrail | CreateAccessKey | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 | us-east-1 |
| r7pa28 | 2026-11-27 02:57:30 | GuardDuty | Persistence:IAMUser/AnomalousBehavior (severity 5), api CreateAccessKey | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.170 (OVH SAS, France) | eu-central-2 |
| r7pa15 | 2026-11-27 03:11:00 | CloudTrail | GetCallerIdentity | IAMUser ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.249 | eu-central-2 |
| r7pa29 | 2026-11-27 03:11:36 | CloudTrail | ListSecrets | IAMUser ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.249 | eu-central-2 |
| r7pa30 | 2026-11-27 03:12:24 | CloudTrail | GetSecretValue | IAMUser ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.249 | eu-central-2 |
| r7pa31 | 2026-11-27 03:12:54 | CloudTrail | GetSecretValue | IAMUser ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.249 | eu-central-2 |
