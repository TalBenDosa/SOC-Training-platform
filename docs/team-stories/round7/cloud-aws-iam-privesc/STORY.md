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
   `responseElements.instancesSet.items[].iamInstanceProfile.arn` of `RunInstances` (S11).
3. **It differs from every team story in the pool.** The five AWS team stories of round 6 all start from an IAM Identity Center
   session, and the two that reach administrator rights escalate by creating a role an outside account assumes, or by changing a Lambda function.
   Here the entry is a long-term access key of a build user, the target is an EC2 instance profile, nothing leaves the
   account, and the attacker's own address never makes the privileged call.
4. **The look-alike is genuinely hard.** The legitimate image bake is the same user, the same access key and the same
   API. Only the source, the client and the profile in the response differ.

The CreatePolicyVersion path is not lost: it is the single-player twin (section 7), so the catalog now holds both.

## 1. Premise (team)

The company bakes a golden machine image every week. A pipeline user, `svc-ami-bake`, launches a builder instance with
the low-privilege `ami-bake-instance` profile. Its policy lets it run and terminate instances and pass a role to EC2,
but the PassRole statement was written for every role in the account. Its long-term access key is used one night from
an address that is not the build runner. The key cannot list users. It lists roles and instance profiles, launches a
small instance with the `platform-admin-automation` profile, and a few minutes later that instance's role session
attaches `AdministratorAccess` to `svc-ami-bake`. The user then terminates the instance and creates a second access
key for the existing administrator `ops-breakglass`, which is used from another address.

The attacker wants standing administrative access to the account. They get in with a leaked long-term key.

## 2. Kill chain (team)

Addresses are the authored documentation addresses; the engine re-draws outside addresses per render and moves private
ones into the company's subnet. Account id, ARNs and the region are re-homed per company.

| # | Row | What the attacker does | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|---|
| 1 | r7pa04 | Checks who the key is | T1078.004 Valid Accounts: Cloud Accounts (Initial Access) | CloudTrail, `sts.amazonaws.com` | `GetCallerIdentity` | IAMUser `svc-ami-bake`, key `AKIAV3HN8QT6WEXAMPLE` | 192.0.2.118 | The build key is in use from a public address, with the AWS CLI |
| 2 | r7pa05 | Tries to list users, is refused | T1087.004 Account Discovery: Cloud Account (Discovery) | CloudTrail, `iam.amazonaws.com` | `ListUsers`, `errorCode` `AccessDenied` | same | 192.0.2.118 | The key is low-privileged: it may not read IAM users |
| 3 | r7pa06 | Lists roles | T1087.004 (Discovery) | CloudTrail, IAM | `ListRoles` | same | 192.0.2.118 | A build key is reading the account's roles |
| 4 | r7pa07 | Lists instance profiles | T1087.004 (Discovery) | CloudTrail, IAM | `ListInstanceProfiles` | same | 192.0.2.118 | It wants to know which roles can be given to an instance |
| 5 | r7pa08 | (detection) | T1087.004 | GuardDuty | `Discovery:IAMUser/AnomalousBehavior`, api `ListInstanceProfiles` | AccessKey of IAMUser `svc-ami-bake` | 192.0.2.118 | First alert, severity Low: the same key, address and API as row 4 |
| 6 | r7pa09 | Launches an instance and passes the administrative role to it | T1548.005 Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access (Privilege Escalation) | CloudTrail, `ec2.amazonaws.com` | `RunInstances` | same IAMUser | 192.0.2.118 | Response: instance `i-0a7d3f91c2e84b6d5`, `iamInstanceProfile.arn` ends `instance-profile/platform-admin-automation` |
| 7 | r7pa10 | (EC2 does this for the instance) | T1548.005 (Privilege Escalation) | CloudTrail, `sts.amazonaws.com` | `AssumeRole` | `AWSService`, `invokedBy` `ec2.amazonaws.com` | `ec2.amazonaws.com` | `roleArn` `role/platform-admin-automation`, `roleSessionName` = the instance id, and the session's key `ASIAT6QX9LB2NEXAMPLE` |
| 8 | r7pa11 | From the instance, grants its launcher administrator rights | T1098.003 Account Manipulation: Additional Cloud Roles (Privilege Escalation) | CloudTrail, IAM | `AttachUserPolicy` (`userName` `svc-ami-bake`, `policyArn` `arn:aws:iam::aws:policy/AdministratorAccess`) | AssumedRole `platform-admin-automation/i-0a7d3f91c2e84b6d5`, `ec2RoleDelivery` 2.0, key `ASIAT6QX9LB2NEXAMPLE` | 198.51.100.61 (the instance's public address) | An instance that is a few minutes old made its own launcher an administrator |
| 9 | r7pa12 | (detection) | T1098.003 | GuardDuty | `PrivilegeEscalation:IAMUser/AnomalousBehavior`, api `AttachUserPolicy` | AccessKey of AssumedRole `platform-admin-automation` | 198.51.100.61 | Severity Medium: names the role session's key, not the user's |
| 10 | r7pa13 | Removes the instance | T1578.003 Modify Cloud Compute Infrastructure: Delete Cloud Instance (Defense Impairment) | CloudTrail, EC2 | `TerminateInstances` | IAMUser `svc-ami-bake` | 192.0.2.118 | The instance of row 6 is gone minutes after launch: no disk to image |
| 11 | r7pa14 | Creates a second key for an existing administrator | T1098.001 Account Manipulation: Additional Cloud Credentials (Persistence) | CloudTrail, IAM | `CreateAccessKey` (`userName` `ops-breakglass`) | IAMUser `svc-ami-bake` | 192.0.2.118 | The key that was refused `ListUsers` now changes another user; response `accessKey.accessKeyId` `AKIAE4WK7ZD9REXAMPLE` |
| 12 | r7pa15 | Uses the new key | T1078.004 (Initial Access) | CloudTrail, STS | `GetCallerIdentity` | IAMUser `ops-breakglass`, key `AKIAE4WK7ZD9REXAMPLE` | 192.0.2.119 | The administrator's new key works from a second outside address |

Rows per data source (team, 16): CloudTrail 13 (10 attack, 3 look-alike), GuardDuty 2, ServiceNow 1.

## 3. What is deliberately not logged

| Step | Why there is no row | How the story stays investigable |
|---|---|---|
| How the access key leaked | Nothing in AWS records a key being copied out of a build system | The first row is the key at a new address with a new client |
| `iam:PassRole` itself | It is a permission check inside `RunInstances`, not an API call; CloudTrail writes no PassRole record (S2) | The passed profile is in the `RunInstances` response, and EC2's `AssumeRole` names the role and the instance |
| What the instance was told to run | The management trail shows the launch, not what runs on the instance. The request's `userData` and `iamInstanceProfile` fields are left out of the row because their exact CloudTrail form was not verified in this run (see `unverified`) | The instance's actions are visible as API calls of its role session |
| Anything on the instance (processes, shell) | A fresh image with no agent; and the instance is terminated in row 10 | The role session's CloudTrail rows are the only evidence, which is the point of the exercise |
| The attacker reaching the instance | The story has no VPC Flow Log rows: the instance acts by itself and nothing connects in | The session's calls come from the instance's own public address, never from the attacker's |
| Reads the administrator key performs later | Out of the story's window | The last row proves the key works; scoping what it did next is the Tier-3 task |

GuardDuty note: there is no `InstanceCredentialExfiltration` finding, and that is correct. The role credentials are used
from the instance, inside the account. Those findings fire when instance credentials are used from another account or
from outside AWS (S3). The research source says the same about this path (S4).

## 4. The benign look-alike (team)

Four rows, all with the incident id and marked as the false-positive twin:

| Row | Source | Operation | Why it is legitimate |
|---|---|---|---|
| r7pa00 | ServiceNow | change request CHG0064102, state Implement | The weekly golden image bake, named user, named profile |
| r7pa01 | CloudTrail | `RunInstances` by `svc-ami-bake`, same key `AKIAV3HN8QT6WEXAMPLE` | From the build runner's private address through the VPC endpoint (`vpcEndpointId` present), Boto3, profile `ami-bake-instance` in the response |
| r7pa02 | CloudTrail | `AssumeRole` by `ec2.amazonaws.com` for `i-04c9e2b7a1f63d80e` | EC2 fetching role credentials for the bake instance: every instance with a profile produces this record |
| r7pa03 | CloudTrail | `GetCallerIdentity` by `ami-bake-instance/i-04c9e2b7a1f63d80e` | The bake script's first step, from a private address of the build subnet |

`RunInstances` (r7pa01 against r7pa09) and the service `AssumeRole` (r7pa02 against r7pa10) have identical request and
response field sets (the round test asserts it). The trainee cannot separate them by shape, by principal or by access
key. What separates them: `sourceIPAddress` (private with a VPC endpoint against public), `userAgent`, the profile ARN
in the response, the change ticket, and what the instance's session does next (it checks its identity; it does not
write to IAM).

## 5. The pivots

| Pivot | Value | Appears in |
|---|---|---|
| Build user's access key | `AKIAV3HN8QT6WEXAMPLE` | r7pa01, r7pa04 to r7pa07, r7pa08 (GuardDuty), r7pa09, r7pa13, r7pa14 |
| Attacker address | 192.0.2.118 | r7pa04 to r7pa09, r7pa13, r7pa14 |
| Instance id | `i-0a7d3f91c2e84b6d5` | r7pa09 (response), r7pa10 (`roleSessionName`, `assumedRoleUser.arn`), r7pa11 (`userIdentity.arn`, `principalId`), r7pa13 (request and response) |
| Passed role | `platform-admin-automation` | r7pa09 (instance profile ARN), r7pa10 (`roleArn`, `resources[].ARN`), r7pa11 (`sessionIssuer`), r7pa12 (GuardDuty `userName`) |
| Instance session key | `ASIAT6QX9LB2NEXAMPLE` | r7pa10 (`responseElements.credentials.accessKeyId`), r7pa11, r7pa12 |
| Session creation time | the time of r7pa10 | r7pa10 (`eventTime`), r7pa11 (`sessionContext.attributes.creationDate`) |
| Instance public address | 198.51.100.61 | r7pa11, r7pa12 |
| Escalated user | `svc-ami-bake` | caller of r7pa09, target (`requestParameters.userName`) of r7pa11, caller of r7pa14 |
| New administrator key | `AKIAE4WK7ZD9REXAMPLE` | r7pa14 (`responseElements.accessKey.accessKeyId`), r7pa15 |
| Bake instance id (look-alike) | `i-04c9e2b7a1f63d80e` | r7pa01, r7pa02, r7pa03 |
| Bake session key (look-alike) | `ASIAK8DM3RW7PEXAMPLE` | r7pa02, r7pa03 |

## 6. Roles in the team

- **Tier-1** should notice the GuardDuty Discovery finding (Low) on a build key and then the PrivilegeEscalation finding
  (Medium). The trap: the bake's own `RunInstances` by the same key sits earlier in the feed with a change ticket, and
  the second finding names a role, not the user. A Tier-1 who closes it as "pipeline activity" has missed it.
- **Tier-2** should establish the chain: the key at a public address, the refused `ListUsers`, the launch with the
  administrative profile, EC2's `AssumeRole` with the instance id as session name, and the session attaching the
  policy to the very user that launched the instance.
- **Tier-3** should confirm scope: every row of the instance session key, the user's rows after the grant (the
  termination, the new key for `ops-breakglass`), the new key's first use, and what cannot be recovered (the instance
  is gone). They should also state the root cause: the user may pass any role.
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
| 2 | r7pv03 | `CreateUser` `svc-etl-archive`, `AccessDenied` | T1136.003 (Persistence) | Proves the key was low-privileged |
| 3 | r7pv04 | `ListAttachedUserPolicies` (`userName` itself) | T1069.003 (Discovery) | |
| 4 | r7pv05 | `GetPolicy` (`policyArn`) | T1069.003 (Discovery) | |
| 5 | r7pv06 | `ListPolicyVersions` (`policyArn`) | T1069.003 (Discovery) | |
| 6 | r7pv07 | `CreatePolicyVersion`, `setAsDefault` true, document `Action * / Resource *`, response v4 default | T1098.003 (Privilege Escalation) | Same shape as r7pv01 |
| 7 | r7pv08 | GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior`, api `CreatePolicyVersion` | T1098.003 | Medium |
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
