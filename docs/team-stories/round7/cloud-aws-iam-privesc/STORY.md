# AWS IAM privilege escalation: story brief

Family `cloud-aws-iam-privesc` (category: cloud, from the id prefix). Code: `src/app/(app)/dashboard/cloud-stories/round7-aws.ts`.

| Variant | Story id | Mode | Complexity | Companies |
|---|---|---|---|---|
| Team Training | `cloud-aws-iam-privesc-passrole-instance` | team (`teamOnly`) | advanced | rocketstack, globallogis, quantumbank |
| Single player twin | `cloud-aws-iam-privesc-policy-version` | solo | core | rocketstack, globallogis, quantumbank |

Source ids (S1 ...) refer to `evidence.json`.

## 0. Which path, and why

The use case names two classic in-account paths: `iam:CreatePolicyVersion` with set-as-default, and `iam:PassRole` to a
service the attacker controls. The Team Training story uses **PassRole to an EC2 instance** (S4, method 3). Reasons:

1. **It leaves the richer trail.** CreatePolicyVersion is one identity and one write. PassRole to EC2 crosses three
   identities, and each hand-over is a pivot the analyst has to make: the IAM user launches the instance, the EC2
   service assumes the role for it, and the role session (named after the instance id) acts.
2. **The key fact is hidden where a beginner does not look.** `PassRole` is a permission, not an API call, and
   CloudTrail writes no record for it (S2). The passed role has to be read out of the record that created the resource:
   `requestParameters.iamInstanceProfile.arn` and `responseElements.instancesSet.items[].iamInstanceProfile.arn` of
   `RunInstances` (S27, S18).
3. **It differs from every team story in the pool.** The five AWS team stories of round 6 all start from an IAM Identity Center
   session, and the two that reach administrator rights escalate by creating a role an outside account assumes, or by changing a Lambda function.
   Here the entry is a long-term access key of a build user, the target is an EC2 instance profile, nothing leaves the
   account, and the attacker's own address never makes the privileged call.
4. **The look-alike is genuinely hard.** The legitimate image bake is the same user, the same access key and the same
   API. Only the source, the client and the profile differ. After the QA round of 2026-11-29 the listing, the
   termination and the key creation have legitimate twins too.

The CreatePolicyVersion path is not lost: it is the single-player twin (section 7), so the catalog now holds both.

## 1. Premise (team)

The company bakes a golden machine image every week. A pipeline user, `svc-ami-bake`, launches a builder instance with
the low-privilege `ami-bake-instance` profile. Its policy lets it run and terminate instances and pass a role to EC2,
but the PassRole statement was written for every role in the account. Its long-term access key is used one night from
an address that is not the build runner. The key cannot list users. It lists roles and instance profiles, reads the
`platform-admin-automation` role and the policies attached to it, launches a small instance with that role's profile
and with user data, and a few minutes later that instance's role session attaches `AdministratorAccess` to
`svc-ami-bake`. The user then terminates the instance and creates a second access key for the existing administrator
`ops-breakglass`, which is used from another address.

The attacker wants standing administrative access to the account. They get in with a leaked long-term key.

### The instance's network identity (decided in the QA round of 2026-11-29)

The build subnet is private. Calls to regional services that have an interface endpoint in the VPC (EC2, STS) arrive
from a private address with a `vpcEndpointId`. IAM is a global service and the VPC has no endpoint for it, so every IAM
call a workload of the VPC makes leaves through the VPC's NAT gateway and arrives from the gateway's one public address
(authored 198.51.100.61). **The address of the `AttachUserPolicy` row is that NAT address, not an outside one.** A
trainee can place it without being told: three earlier look-alike rows of the VPC's own workloads show the same address
(the pipeline role, the nightly inventory role, and the bake instance's own session reading its role), and the bake
instance and the launched instance are in the same subnet (`subnetId` in both `RunInstances` records). The GuardDuty
finding on the call names the address's organization as Amazon.

Because the role credentials are used from the instance through the account's own gateway, GuardDuty raises no
`InstanceCredentialExfiltration` finding: the OutsideAWS type is for a host outside AWS, the InsideAWS type for an
address owned by another AWS account (S3). The story therefore proves "the instance did it", not "the credentials were
taken off it".

The instance's private address is not printed in the `RunInstances` response although a real response has one: the
engine moves only addresses that are a row's source or destination into the company's subnets, and an address inside a
response would stay in the authoring subnet and contradict the rest.

## 2. Kill chain (team)

Addresses are the authored documentation addresses; the engine re-draws outside addresses per render and moves private
ones into the company's subnet. Account id, ARNs and the region are re-homed per company.

| # | Row | What the attacker does | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|---|
| 1 | r7pa04 | Checks who the key is | T1078.004 Valid Accounts: Cloud Accounts (Initial Access) | CloudTrail, `sts.amazonaws.com` | `GetCallerIdentity` | IAMUser `svc-ami-bake`, key `AKIAV3HN8QT6WEXAMPLE` | 192.0.2.118 | The build key is in use from a public address, with the AWS CLI |
| 2 | r7pa05 | Tries to list users, is refused | T1087.004 Account Discovery: Cloud Account (Discovery) | CloudTrail, `iam.amazonaws.com` | `ListUsers`, `errorCode` `AccessDenied`, `errorMessage` "User: ... is not authorized to perform: iam:ListUsers ..." | same | 192.0.2.118 | The key is low-privileged: it may not read IAM users |
| 3 | r7pa06 | Lists roles | T1087.004 (Discovery) | CloudTrail, IAM | `ListRoles` | same | 192.0.2.118 | A build key is reading the account's roles |
| 4 | r7pa07 | Lists instance profiles | T1087.004 (Discovery) | CloudTrail, IAM | `ListInstanceProfiles` | same | 192.0.2.118 | It wants to know which roles can be given to an instance |
| 5 | r7pa21 | Reads the administrative role (its trust policy says who may assume it) | T1069.003 Permission Groups Discovery: Cloud Groups (Discovery) | CloudTrail, IAM | `GetRole` (`roleName` `platform-admin-automation`) | same | 192.0.2.118 | The key has picked one role out of the list |
| 6 | r7pa22 | Reads which policies that role has | T1069.003 (Discovery) | CloudTrail, IAM | `ListAttachedRolePolicies` (`roleName` `platform-admin-automation`) | same | 192.0.2.118 | It checks what the role can do before using it |
| 7 | r7pa08 | (detection) | T1087.004 | GuardDuty | `Discovery:IAMUser/AnomalousBehavior`, api `ListInstanceProfiles` | AccessKey of IAMUser `svc-ami-bake` | 192.0.2.118 | First alert, severity Low: the same key, address, API and user agent as row 4; the activity time is row 4's time, the finding is made later |
| 8 | r7pa09 | Launches an instance and passes the administrative role to it | T1548.005 Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access (Privilege Escalation) | CloudTrail, `ec2.amazonaws.com` | `RunInstances` | same IAMUser | 192.0.2.118 | Request: `iamInstanceProfile.arn` ends `instance-profile/platform-admin-automation`, `userData` `<sensitiveDataRemoved>` (something was given to the instance to run; CloudTrail never records what). Response: instance `i-0a7d3f91c2e84b6d5` with the same profile |
| 9 | r7pa10 | (EC2 does this for the instance) | T1548.005 (Privilege Escalation) | CloudTrail, `sts.amazonaws.com` | `AssumeRole` | `AWSService`, `invokedBy` `ec2.amazonaws.com` | `ec2.amazonaws.com` | `roleArn` `role/platform-admin-automation`, `roleSessionName` = the instance id, and the session's key `ASIAT6QX9LB2NEXAMPLE` |
| 10 | r7pa11 | From the instance, grants its launcher administrator rights | T1098.003 Account Manipulation: Additional Cloud Roles (Privilege Escalation) | CloudTrail, IAM | `AttachUserPolicy` (`userName` `svc-ami-bake`, `policyArn` `arn:aws:iam::aws:policy/AdministratorAccess`) | AssumedRole `platform-admin-automation/i-0a7d3f91c2e84b6d5`, `ec2RoleDelivery` 2.0, key `ASIAT6QX9LB2NEXAMPLE` | 198.51.100.61 (the VPC's NAT address) | An instance that is a few minutes old made its own launcher an administrator, from inside the VPC |
| 11 | r7pa13 | Removes the instance | T1578.003 Modify Cloud Compute Infrastructure: Delete Cloud Instance (Defense Impairment) | CloudTrail, EC2 | `TerminateInstances` | IAMUser `svc-ami-bake` | 192.0.2.118 | The instance of row 8 is gone minutes after launch: no disk to image |
| 12 | r7pa12 | (detection) | T1098.003 | GuardDuty | `PrivilegeEscalation:IAMUser/AnomalousBehavior`, api `AttachUserPolicy` | AccessKey of AssumedRole `platform-admin-automation`, `principalId` ends `:i-0a7d3f91c2e84b6d5` | 198.51.100.61, organization AMAZON-02 | Severity Medium: names the role session (the instance), its key and the call's time; it is made after the instance is already terminated |
| 13 | r7pa14 | Creates a second key for an existing administrator | T1098.001 Account Manipulation: Additional Cloud Credentials (Persistence) | CloudTrail, IAM | `CreateAccessKey` (`userName` `ops-breakglass`) | IAMUser `svc-ami-bake` | 192.0.2.118 | The key that was refused `ListUsers` now changes another user; response `accessKey.accessKeyId` `AKIAE4WK7ZD9REXAMPLE` |
| 14 | r7pa15 | Uses the new key | T1078.004 (Initial Access) | CloudTrail, STS | `GetCallerIdentity` | IAMUser `ops-breakglass`, key `AKIAE4WK7ZD9REXAMPLE` | 192.0.2.119 | The administrator's new key works from a second outside address, with another client build |

Rows per data source (team, 23): CloudTrail 20 (12 attack, 8 look-alike), GuardDuty 2, ServiceNow 1.

## 3. What is deliberately not logged

| Step | Why there is no row | How the story stays investigable |
|---|---|---|
| How the access key leaked | Nothing in AWS records a key being copied out of a build system | The first row is the key at a new address with a new client |
| `iam:PassRole` itself | It is a permission check inside `RunInstances`, not an API call; CloudTrail writes no PassRole record (S2) | The passed profile is in the `RunInstances` request and response, and EC2's `AssumeRole` names the role and the instance |
| What the instance was told to run | CloudTrail records that user data was supplied, as the fixed text `<sensitiveDataRemoved>`, never its content (S27) | The request shows user data was passed; the instance's actions are visible as API calls of its role session |
| Anything on the instance (processes, shell) | A fresh image with no agent; and the instance is terminated in row 11 | The role session's CloudTrail rows are the only evidence, which is the point of the exercise |
| The attacker reaching the instance | Nothing connects in: the instance acts by itself from its user data. The story has no VPC Flow Log rows | The session's one call comes from the VPC's NAT address, never from the attacker's |
| The instance's private address | Left out of the `RunInstances` response (engine reason, section 1) | `subnetId` and `vpcId` in the response place the instance; the NAT address places its IAM call |
| Which subnet and security group to use | A `DescribeSubnets` / `DescribeSecurityGroups` call would show the look-up, but the CloudTrail form of their request was not read in a source in this run (`unverified`) | The launch reuses the bake's subnet and security group, both of which a holder of the build key would know from the bake's own configuration |
| Reads the administrator key performs later | Out of the story's window | The last row proves the key works; scoping what it did next is the Tier-3 task |

GuardDuty timing: a finding is made after the call it describes. `service.eventFirstSeen` is the call's time and
`createdAt` is later. As authored, the Discovery finding is made about three minutes after the listing and the
PrivilegeEscalation finding four minutes after the grant, by which time the instance is already terminated. GuardDuty's
documentation gives no figure for this delay (it says findings are sent in near real time once made), so the story
claims an order, not a duration. The team feed compresses every story to a single shift, so the gap a trainee sees
between the two timestamps is shorter than authored; the order is kept.

## 4. The benign look-alikes (team)

Nine rows, all with the incident id and marked as false-positive twins. Each attack operation that a trainee could
flag on its name alone has a legitimate twin of the same shape and the same severity:

| Row | Source | Operation | Twin of | Why it is legitimate |
|---|---|---|---|---|
| r7pa19 | CloudTrail | `CreateAccessKey` for `svc-artifact-sync` by role session `platform-pipeline-apply/pipeline-7733`, Terraform, from the NAT address | r7pa14 | A scheduled key rotation by the pipeline's role, from inside the VPC; the key is then used by its own user from the build runner |
| r7pa20 | CloudTrail | `GetCallerIdentity` by `svc-artifact-sync` with the new key, from the build runner | r7pa15 | The rotated key's first use, by the user it was made for, from a private address through the VPC endpoint |
| r7pa16 | CloudTrail | `ListInstanceProfiles` by role session `iam-inventory-reader/nightly-inventory`, from the NAT address | r7pa07 | The nightly IAM inventory, a read-only role |
| r7pa00 | ServiceNow | change request CHG0064102, state Implement | | The weekly golden image bake, named user, named profile, "terminated after the image is registered" |
| r7pa01 | CloudTrail | `RunInstances` by `svc-ami-bake`, same key `AKIAV3HN8QT6WEXAMPLE` | r7pa09 | From the build runner's private address through the VPC endpoint (`vpcEndpointId` present), Boto3, profile `ami-bake-instance` in the request and the response |
| r7pa02 | CloudTrail | `AssumeRole` by `ec2.amazonaws.com` for `i-04c9e2b7a1f63d80e` | r7pa10 | EC2 fetching role credentials for the bake instance: every instance with a profile produces this record |
| r7pa03 | CloudTrail | `GetCallerIdentity` by `ami-bake-instance/i-04c9e2b7a1f63d80e` | | The bake script's first step, from a private address of the build subnet |
| r7pa17 | CloudTrail | `GetRole` (`roleName` `ami-bake-instance`) by the bake instance's session, from the NAT address | r7pa21 | The bake script reading its own role; this is the row that shows an instance of the build subnet reaching IAM from the NAT address |
| r7pa18 | CloudTrail | `TerminateInstances` of the bake instance by `svc-ami-bake`, from the build runner | r7pa13 | The end of the bake, as the change says |

`RunInstances`, the service `AssumeRole`, `TerminateInstances`, `CreateAccessKey`, `GetRole` and `ListInstanceProfiles`
each have identical request and response field sets on their two rows (the round test asserts it), and the two rows of
a pair have the same severity. The trainee cannot separate them by shape, by severity, by key-id form, or (for the
launch and the termination) by principal or access key. What separates them: `sourceIPAddress` (private with a VPC
endpoint, or the NAT address, against an outside address), `userAgent`, the profile ARN, whose key is made and who uses
it next, the change ticket, and what the instance's session does next (the bake's reads its own role; the other one
writes to IAM).

## 5. The pivots

| Pivot | Value | Appears in |
|---|---|---|
| Build user's access key | `AKIAV3HN8QT6WEXAMPLE` | r7pa01, r7pa18, r7pa04 to r7pa07, r7pa21, r7pa22, r7pa08 (GuardDuty), r7pa09, r7pa13, r7pa14 |
| Attacker address | 192.0.2.118 | r7pa04 to r7pa07, r7pa21, r7pa22, r7pa08, r7pa09, r7pa13, r7pa14 |
| Instance id | `i-0a7d3f91c2e84b6d5` | r7pa09 (response), r7pa10 (`roleSessionName`, `assumedRoleUser.arn`), r7pa11 (`userIdentity.arn`, `principalId`), r7pa12 (GuardDuty `principalId`), r7pa13 (request and response) |
| Passed role | `platform-admin-automation` | r7pa21 and r7pa22 (`roleName`), r7pa09 (instance profile ARN, request and response), r7pa10 (`roleArn`, `resources[].ARN`), r7pa11 (`sessionIssuer`), r7pa12 (GuardDuty `userName`) |
| Instance session key | `ASIAT6QX9LB2NEXAMPLE` | r7pa10 (`responseElements.credentials.accessKeyId`), r7pa11, r7pa12 |
| Role session principal id | `<role id>:i-0a7d3f91c2e84b6d5` | r7pa11 (`userIdentity.principalId`), r7pa12 (`resource.accessKeyDetails.principalId`) |
| Session creation time | the time of r7pa10 | r7pa10 (`eventTime`), r7pa11 (`sessionContext.attributes.creationDate`) |
| Time of the granting call | the time of r7pa11 | r7pa11 (`eventTime`), r7pa12 (`service.eventFirstSeen`) |
| The VPC's NAT address | 198.51.100.61 | r7pa19, r7pa16, r7pa17 (look-alikes), r7pa11, r7pa12 |
| Subnet and security group | `subnet-0b61d4e8a27c935f1`, `sg-0d52a7c9e41b6f380` | r7pa01, r7pa09 |
| Escalated user | `svc-ami-bake` | caller of r7pa09, target (`requestParameters.userName`) of r7pa11, caller of r7pa14 |
| New administrator key | `AKIAE4WK7ZD9REXAMPLE` | r7pa14 (`responseElements.accessKey.accessKeyId`), r7pa15 |
| Bake instance id (look-alike) | `i-04c9e2b7a1f63d80e` | r7pa01, r7pa02, r7pa03, r7pa17, r7pa18 |
| Bake session key (look-alike) | `ASIAK8DM3RW7PEXAMPLE` | r7pa02, r7pa03, r7pa17 |
| Rotated key (look-alike) | `AKIAQ7MB4XN2SEXAMPLE` | r7pa19 (response), r7pa20 |

## 6. Roles in the team

- **Tier-1** should notice the GuardDuty Discovery finding (Low) on a build key and then the PrivilegeEscalation finding
  (Medium). The trap: the bake's own `RunInstances` and `TerminateInstances` by the same key sit earlier in the feed
  with a change ticket, a key is made for another user by the pipeline, and the second finding names a role session
  calling from an Amazon address. A Tier-1 who closes it as "pipeline activity" has missed it.
- **Tier-2** should establish the chain: the key at a public address, the refused `ListUsers`, the two reads of the
  administrative role, the launch with that role's profile and with user data, EC2's `AssumeRole` with the instance id
  as session name, and the session attaching the policy to the very user that launched the instance.
- **Tier-3** should confirm scope and mechanism: every row of the instance session key, that its one call came from the
  VPC's NAT address (so the instance made it; the credentials were not used elsewhere, and no credential exfiltration
  finding exists), the user's rows after the grant (the termination, the new key for `ops-breakglass`), the new key's
  first use, and what cannot be recovered (the user data's content; the instance is gone). They should also state the
  root cause: the user may pass any role.
- **SOC Manager** will be asked to approve: deactivating both access keys of `ops-breakglass` and the key of
  `svc-ami-bake`, detaching `AdministratorAccess` from `svc-ami-bake`, and revoking sessions of
  `platform-admin-automation`. Hard calls: `svc-ami-bake` is the weekly bake (a real change is open, CHG0064102);
  `ops-breakglass` is the break-glass administrator, so cutting its keys removes the emergency way in; and revoking
  the automation role's sessions stops whatever automation legitimately runs under it.

## 7. The solo twin

`cloud-aws-iam-privesc-policy-version` (core). Shares the technique family (in-account escalation by a low-privilege
principal) and nothing else: other user, other addresses, other resources, other change, no instance at all.

Premise: a nightly data job's user, `svc-etl-nightly`, has a customer managed policy, `etl-nightly-access`, attached.
So that the job's own deployment could update it, the policy lets the user create versions of that same policy. Its key
is used from an outside address: a `CreateUser` call is refused, the key reads which policy is attached to it and the
policy's versions, then publishes version v4 as the default, allowing every action on every resource (S7, S16). The
same `CreateUser` call now succeeds; the new user gets `AdministratorAccess` and an access key, which is used from a
second address.

| # | Row | Operation | ATT&CK | Notes |
|---|---|---|---|---|
| look-alike | r7pv00 | ServiceNow change CHG0064087 | | The approved policy change |
| look-alike | r7pv01 | `CreatePolicyVersion` by role session `terraform-apply/pipeline-9140`, `setAsDefault` true, v3 | | Terraform client from inside the VPC; the document adds two S3 read actions on one bucket |
| 1 | r7pv02 | `GetCallerIdentity` | T1078.004 (Initial Access) | `svc-etl-nightly`, key `AKIAN5RC8JW3TEXAMPLE`, 192.0.2.120, Boto3 |
| 2 | r7pv03 | `CreateUser` `svc-etl-archive`, `AccessDenied` with its `errorMessage` | T1136.003 (Persistence) | Proves the key was low-privileged |
| 3 | r7pv04 | `ListAttachedUserPolicies` (`userName` itself) | T1069.003 (Discovery) | |
| 4 | r7pv05 | `GetPolicy` (`policyArn`) | T1069.003 (Discovery) | |
| 5 | r7pv06 | `ListPolicyVersions` (`policyArn`) | T1069.003 (Discovery) | |
| 6 | r7pv07 | `CreatePolicyVersion`, `setAsDefault` true, document `Action * / Resource *`, response v4 default | T1098.003 (Privilege Escalation) | Same shape as r7pv01 |
| 7 | r7pv08 | GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior`, api `CreatePolicyVersion` | T1098.003 | Medium; activity time is the time of row 6 |
| 8 | r7pv09 | `CreateUser` `svc-etl-archive`, success | T1136.003 (Persistence) | The call of row 2, now allowed |
| 9 | r7pv10 | `AttachUserPolicy` AdministratorAccess to `svc-etl-archive` | T1098.003 (Persistence) | |
| 10 | r7pv11 | `CreateAccessKey` for `svc-etl-archive`, response `AKIAZ9LT4QB6XEXAMPLE` | T1098.001 (Persistence) | |
| 11 | r7pv12 | `ListBuckets` by `svc-etl-archive`, key `AKIAZ9LT4QB6XEXAMPLE` | T1619 (Discovery) | 192.0.2.121 |

Rows per data source (solo, 13): CloudTrail 11 (10 attack, 1 look-alike), GuardDuty 1, ServiceNow 1.

Not logged in the twin: how the key leaked; the content of the earlier policy versions (CloudTrail records that
`GetPolicy` and `ListPolicyVersions` were called, read-only calls log no response).

## 8. How an exercise admin reaches the team story

- **Demo companies:** it is in the Team Training pool of rocketstack, globallogis and quantumbank on **hard** (it is
  `advanced`; easy and medium draw foundation and core). It can be pinned as a chosen storyline for those companies.
- **Named organisation:** only when the organisation's Environment includes the **AWS** platform
  (`src/lib/team/environment.ts`), on hard. With the default Environment (Azure and Linux) it is not offered. Checked
  with `teamStoryPool` for `aws`, `azure+aws` (offered) and `azure+linux` (not offered).
- The solo twin never enters the team pool, and the team variant never enters the single-player dashboard.

## 9. Variety

Outside addresses and people are re-drawn by the engine per render. The story fixes no meaning to a specific address.
The plot does not repeat an existing family: no Identity Center session, no cross-account role, no Lambda, no secrets.
