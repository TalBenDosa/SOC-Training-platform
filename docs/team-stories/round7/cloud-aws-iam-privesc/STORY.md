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
   API. Only the source, the client and the profile differ. After the QA rounds of 2026-11-29 and 2026-11-30 the
   listing, the termination, the key creation, the first call of an instance's session, the policy attachment and
   the two secret calls have legitimate twins too.

The CreatePolicyVersion path is not lost: it is the single-player twin (section 7), so the catalog now holds both.

## 1. Premise (team)

The company bakes a golden machine image every week. A pipeline user, `svc-ami-bake`, launches a builder instance with
the low-privilege `ami-bake-instance` profile, registers an image from it and ends it. Its policy lets it run and
terminate instances and pass a role to EC2, but the PassRole statement was written for every role in the account. Its
long-term access key is used one night from an address that is not the build runner. The key cannot list users. It
lists roles and instance profiles, reads the `platform-admin-automation` role and the policies attached to it, launches
a small instance with that role's profile and with user data, and while the instance boots it asks what is attached to
its own user and is refused. The instance's role session then attaches `AdministratorAccess` to `svc-ami-bake`; the
same question is now answered. The user terminates the instance and creates a second access key for the existing
administrator `ops-breakglass`. That key is used from another address: it lists the account's secrets and reads two.

The attacker wants standing administrative access to the account and the secrets it guards. They get in with a
long-term key that had been copied off the build runner: the day before, the same key is seen once from the company's
office with a laptop's CLI, and the office firewall has a desk's session to the STS endpoint at that moment (section 3).

### The instance's network identity

The build subnet is private. Calls to regional services that have an interface endpoint in the VPC (EC2, STS) arrive
from a private address with a `vpcEndpointId`. IAM is a global service and the VPC has no endpoint for it, so every IAM
call a workload of the VPC makes leaves through the VPC's NAT gateway and arrives from the gateway's one public address
(authored 198.51.100.61). **The address of the `AttachUserPolicy` row is that NAT address, not an outside one.** A
trainee has to work that out; no record says it (QA run 3, R3: the change plan used to name the gateway and its
address, and the ticket that clears the bake then explained the grant as well). The evidence: four look-alike rows of
the VPC's own workloads show the address (the nightly inventory role, the bake instance's own session, the pipeline
role twice); the bake instance's session speaks from a private address of the build subnet and, in its next call,
from this address, and the launched instance's session does exactly the same; and the GuardDuty finding on the grant
names the address's organization as Amazon, in the company's own Region.

Because the role credentials are used from the instance through the account's own gateway, GuardDuty raises no
`InstanceCredentialExfiltration` finding: the OutsideAWS type is for a host outside AWS, the InsideAWS type for an
address owned by another AWS account (S3). The story proves "the instance did it", not "the credentials were taken
off it".

### Where the outside addresses are (QA re-test of 2026-11-29)

GuardDuty resolves every public caller address. The story states the place of its outside callers in the finding's
own `remoteIpDetails` (`placeOutsideCallers`): the intruder's first address is on a hosting network abroad, never
the head-office country or carrier of a company that runs AWS. The office egress and the NAT address keep their own
place (the office; Amazon in the company's Region).

**No row carries a console location block (QA run 3, R1).** The second round wrote the place on every row with an
outside address, as the console's `geo` block. It then existed on 17 of 21 attack rows, on no look-alike row and on
one background row in 89: a mark on the attack. The choice between "every row with a public address carries it" and
"no CloudTrail or GuardDuty row carries it" was made on what the products write: a CloudTrail record has
`sourceIPAddress` and no field for a place (S43); GuardDuty writes the place inside the finding (S44). So the place
lives in the finding and nowhere else, for attack rows, look-alike rows and background rows alike. The second
outside address (the planted key's) has no finding and therefore no stated place: the trainee has an address that no
earlier row shows, and nothing more, as CloudTrail would give them.

## 2. Kill chain (team)

Addresses are the authored documentation addresses; the engine re-draws outside addresses per render and moves private
ones into the company's subnet. Account id, ARNs and the region are re-homed per company.

| # | Row | What the attacker does | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|---|
| 1 | r7pa04 | Checks who the key is | T1078.004 Valid Accounts: Cloud Accounts (Initial Access) | CloudTrail, `sts.amazonaws.com` | `GetCallerIdentity` | IAMUser `svc-ami-bake`, key `AKIAV3HN8QT6WEXAMPLE` | 192.0.2.118 | The build key is in use from a public address, with the AWS CLI on Linux |
| 2 | r7pa05 | Tries to list users, is refused | T1087.004 Account Discovery: Cloud Account (Discovery) | CloudTrail, IAM | `ListUsers`, `errorCode` `AccessDenied` with its `errorMessage` | same | 192.0.2.118 | The key is low-privileged |
| 3 | r7pa06 | Lists roles | T1087.004 (Discovery) | CloudTrail, IAM | `ListRoles` | same | 192.0.2.118 | A build key is reading the account's roles |
| 4 | r7pa07 | Lists instance profiles | T1087.004 (Discovery) | CloudTrail, IAM | `ListInstanceProfiles` | same | 192.0.2.118 | It wants to know which roles can be given to an instance |
| 5 | r7pa21 | Reads the administrative role | T1069.003 Permission Groups Discovery: Cloud Groups (Discovery) | CloudTrail, IAM | `GetRole` (`roleName` `platform-admin-automation`) | same | 192.0.2.118 | The key has picked one role out of the list |
| 6 | r7pa22 | Reads which policies that role has | T1069.003 (Discovery) | CloudTrail, IAM | `ListAttachedRolePolicies` | same | 192.0.2.118 | It checks what the role can do before using it |
| 7 | r7pa09 | Launches an instance and passes the administrative role to it | T1548.005 Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access (Privilege Escalation) | CloudTrail, `ec2.amazonaws.com` | `RunInstances` | same | 192.0.2.118 | Request: `iamInstanceProfile.arn` ends `instance-profile/platform-admin-automation`, `userData` `<sensitiveDataRemoved>`. Response: instance `i-0a7d3f91c2e84b6d5` with the same profile |
| 8 | r7pa10 | (EC2 does this for the instance) | T1548.005 (Privilege Escalation) | CloudTrail, STS | `AssumeRole` | `AWSService`, `invokedBy` `ec2.amazonaws.com` | `ec2.amazonaws.com` | `roleArn`, `roleSessionName` = the instance id, and the session's key `ASIAT6QX9LB2NEXAMPLE` |
| 9 | r7pa08 | (detection) | T1087.004 | GuardDuty | `Discovery:IAMUser/AnomalousBehavior`, api `ListInstanceProfiles` | AccessKey of IAMUser `svc-ami-bake` | 192.0.2.118, a hosting network abroad | First alert, severity Low: the key, address, API and user agent of row 4; it is made after the instance is already launched |
| 10 | r7pa25 | Asks what is attached to its own user, is refused | T1069.003 (Discovery) | CloudTrail, IAM | `ListAttachedUserPolicies` (`userName` `svc-ami-bake`), `AccessDenied` | IAMUser `svc-ami-bake` | 192.0.2.118 | The key is waiting for something to change on its own user |
| 11 | r7pa26 | The instance's script checks its identity | T1078.004 (Privilege Escalation) | CloudTrail, STS | `GetCallerIdentity` | AssumedRole `platform-admin-automation/i-0a7d3f91c2e84b6d5`, key `ASIAT6QX9LB2NEXAMPLE` | a private address of the build subnet, `vpcEndpointId` present | The session of row 8 is alive, inside the VPC |
| 12 | r7pa11 | From the instance, grants its launcher administrator rights | T1098.003 Account Manipulation: Additional Cloud Roles (Privilege Escalation) | CloudTrail, IAM | `AttachUserPolicy` (`userName` `svc-ami-bake`, `policyArn` `arn:aws:iam::aws:policy/AdministratorAccess`) | same role session | 198.51.100.61 (the NAT address) | An instance that is moments old made its own launcher an administrator |
| 13 | r7pa27 | Asks again, is answered | T1069.003 (Discovery) | CloudTrail, IAM | `ListAttachedUserPolicies` | IAMUser `svc-ami-bake` | 192.0.2.118 | The call refused in row 10 now succeeds: the grant took effect for this key |
| 14 | r7pa13 | Removes the instance | T1578.003 Modify Cloud Compute Infrastructure: Delete Cloud Instance (Defense Impairment) | CloudTrail, EC2 | `TerminateInstances` | IAMUser `svc-ami-bake` | 192.0.2.118 | The instance of row 7 is gone: no disk to image |
| 15 | r7pa12 | (detection) | T1098.003 | GuardDuty | `PrivilegeEscalation:IAMUser/AnomalousBehavior`, api `AttachUserPolicy` | AccessKey of AssumedRole `platform-admin-automation`, `principalId` ends `:i-0a7d3f91c2e84b6d5` | 198.51.100.61, organization AMAZON-02 | Severity Medium; made after the instance is already terminated |
| 16 | r7pa14 | Creates a second key for an existing administrator | T1098.001 Account Manipulation: Additional Cloud Credentials (Persistence) | CloudTrail, IAM | `CreateAccessKey` (`userName` `ops-breakglass`) | IAMUser `svc-ami-bake` | 192.0.2.118 | Response `accessKey.accessKeyId` `AKIAE4WK7ZD9REXAMPLE` |
| 17 | r7pa28 | (detection) | T1098.001 | GuardDuty | `Persistence:IAMUser/AnomalousBehavior`, api `CreateAccessKey` | AccessKey of IAMUser `svc-ami-bake` | 192.0.2.118 | Severity Medium (S3 names `CreateAccessKey` for this type); the key, address and user agent of row 16 |
| 18 | r7pa15 | Uses the new key | T1078.004 (Persistence) | CloudTrail, STS | `GetCallerIdentity` | IAMUser `ops-breakglass`, key `AKIAE4WK7ZD9REXAMPLE` | 192.0.2.119 | The administrator's new key works from a second outside address, with another client |
| 19 | r7pa29 | Lists the secrets | T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores (Credential Access) | CloudTrail, `secretsmanager.amazonaws.com` | `ListSecrets` | same | 192.0.2.119 | The key is looking for what the account guards |
| 20, 21 | r7pa30, r7pa31 | Reads two secrets | T1555.006 (Credential Access) | CloudTrail, Secrets Manager | `GetSecretValue` (`secretId` `prod/billing/ledger-db-admin`, `prod/platform/artifact-signing-key`) | same | 192.0.2.119 | Which secrets are exposed: the scope the team has to rotate. A read-only call logs no response |

Rows per data source (team, 37): CloudTrail 31 (18 attack, 13 look-alike), GuardDuty 3, ServiceNow 2 (both
look-alike), the office firewall 1 (look-alike). The round test caps the story at 37 rows.

## 3. What is deliberately not logged

| Step | Why there is no row | How the story stays investigable |
|---|---|---|
| The key being copied off the build runner | Nothing in AWS records a key being read from a file or a pipeline variable. The companies that host the story have no source that would show it (two of the three have no source-control audit log) | Two look-alike rows. r7pa24: the same key calls `GetCallerIdentity` from the office egress with the AWS CLI on macOS, the day before the intrusion. r7pa36: the office firewall's record of a desk's session to the STS endpoint of the same Region a moment earlier, with the desk's address and its user (QA run 3, R4). In the team feed the two rows are adjacent, the firewall record first, 1.8 seconds apart (QA run 4, F2). Neither is the intruder. Together they say where to ask; they do not say that this desk held the key (any STS call from that desk would leave the same firewall record), and nothing shows how the key left the office |
| `iam:PassRole` itself | A permission check inside `RunInstances`, not an API call (S2) | The passed profile is in the `RunInstances` request and response, and EC2's `AssumeRole` names the role and the instance |
| What the instance was told to run | CloudTrail records that user data was supplied, as `<sensitiveDataRemoved>` (S27) | The instance's actions are visible as API calls of its role session |
| Anything on the instance | A fresh image with no agent; terminated in row 14 | The role session's two CloudTrail rows |
| The attacker reaching the instance | Nothing connects in; the story has no VPC Flow Log rows | The session's calls come from the subnet and the NAT address, never from the attacker's |
| The instance's private address in the launch response | An address inside a response is not moved into the company's subnets by the engine | The session's `GetCallerIdentity` row carries the private address as its source |
| Waiting for the instance (`DescribeInstances`, `DescribeInstanceStatus`) and the subnet look-up | The CloudTrail request form of these calls was not read in a source (`unverified`) | The key's own refused and answered `ListAttachedUserPolicies` rows show the wait |
| The secrets' values | `GetSecretValue` is read-only: CloudTrail logs the `secretId`, never the value (S39) | The two `secretId` values are the scope |
| What the planted key does after the two reads | Out of the story's window | Scoping every row of `AKIAE4WK7ZD9REXAMPLE` is the Tier-3 task |

**What the engine's compression prevents.** The team feed places one row about every ten seconds and maps every
authored time onto that pace (`storyTimeMap`). As authored, the bake runs 31 minutes from launch to termination, the
builder's first call comes 4 minutes after launch, the launched instance's first call 2.6 minutes after its launch,
the findings 3.5 to 6 minutes after their calls, and the intrusion is 26 hours after the bake. In the feed the same
rows are seconds apart: the bake lasts about a minute, the instance's first call comes about 45 seconds after the
launch, a finding about 40 seconds after its call. The fix of this round is in the order and in the number of rows
between two events (three rows now stand between the launch and the instance's first call; the inventory job runs
while the builder boots), which is all a story can set. Real durations cannot be shown in a compressed shift, and the
story claims none.

**One pair is kept together (QA run 4, F2).** r7pa36 and r7pa24 are authored 1.8 seconds apart, and at the feed's
pace they were two positions and 22 seconds apart with a ticket between them, so the hint did not close. The team
timeline now keeps an office firewall record of a session to an AWS API endpoint and the CloudTrail record of the
call it carried at their authored distance, when a story authors the call as its next row, on the service the
endpoint names, at most five seconds later (`buildTimeline.ts`, next to the rule that keeps one web request's WAF,
server and application rows together). Positions do not change; the call's time moves back to the session's time
plus 1.8 seconds, and a supporting row of a team message that would fall between the two lands after them. This
story is the only one in the catalog with such a pair. On every company the firewall's host name is the call's
`tlsDetails.clientProvidedHostHeader`, the firewall's second is two seconds before the call's `eventTime`, and the
firewall's user is the owner of the laptop.

**Change windows (QA run 3, R6).** A time inside a record is mapped like every other time of the story: between two
story rows it lands between their feed times, before the first row and after the last it keeps its authored distance.
A window's end therefore falls in the ten-second gap after the last story row authored before it, whatever its
authored length. What a story can set is which rows stand between the end of the work and the end of the window.
The bake's window (authored two hours, the bake thirty-one minutes) now ends after the six rows of the second change:
in the feed about seventy seconds after the builder is terminated, where the bake itself takes about sixty-five, and
before the office use of the key and before the intruder. The second change is planned to stay open until the old
key is deactivated two days later, so its window ends after the story's last row, on the next day in the feed. The
windows' starts: the bake's request is the story's first row, so its start keeps its authored ten minutes; the second
change's start falls during the bake.

## 4. The benign look-alikes (team)

Sixteen rows, all with the incident id and marked as false-positive twins. Each attack operation that a trainee could
flag on its name alone has a legitimate twin of the same shape and the same severity:

| Row | Source | Operation | Twin of | Why it is legitimate |
|---|---|---|---|---|
| r7pa00 | ServiceNow | change request CHG0064102, Implement, standard, approved, "Weekly golden image bake, platform build" | | The plan is in `description`: one builder in the build subnet with the bake's own profile, image registered, builder removed. It says nothing of the network (R3) |
| r7pa01 | CloudTrail | `RunInstances` by `svc-ami-bake`, same key | r7pa09 | From the build runner's private address through the VPC endpoint, Boto3, profile `ami-bake-instance` |
| r7pa02 | CloudTrail | `AssumeRole` by `ec2.amazonaws.com` for `i-04c9e2b7a1f63d80e` | r7pa10 | Every instance with a profile produces this record |
| r7pa16 | CloudTrail | `ListInstanceProfiles` by role session `iam-inventory-reader/nightly-inventory`, from the NAT address | r7pa07 | The nightly IAM inventory, a read-only role |
| r7pa03 | CloudTrail | `GetCallerIdentity` by `ami-bake-instance/i-04c9e2b7a1f63d80e`, private address | r7pa26 | The bake script's first step |
| r7pa17 | CloudTrail | `GetRole` (`roleName` `ami-bake-instance`) by the bake instance's session, from the NAT address | r7pa21 | The bake script reading its own role |
| r7pa23 | CloudTrail | `CreateImage` (`instanceId` the builder, `name` `golden-base-w48`), response `imageId` | | The image the change exists for, registered from the build runner |
| r7pa18 | CloudTrail | `TerminateInstances` of the builder by `svc-ami-bake`, from the build runner | r7pa13 | The end of the bake, after the image |
| r7pa32 | ServiceNow | change request CHG0064109, Implement, normal, approved, "Artifact sync user: key rotation and registry read access" | | The plan names the user, the new key, the managed policy, and a verification run of the sync job on the build runner with the new key that confirms the caller identity, lists the secrets and reads the artifact signing key (QA run 4, F3): r7pa20, r7pa33 and r7pa34 are that run, and can be checked against the plan by user, key, place and secret. Its window stays open for two days (the old key is deactivated then), so it is open during the intrusion: the trainee has to read which user and which caller it covers (R5) |
| r7pa19 | CloudTrail | `CreateAccessKey` for `svc-artifact-sync` by role session `platform-pipeline-apply/pipeline-7733`, Terraform, from the NAT address | r7pa14 | The key rotation of CHG0064109, by the pipeline's role |
| r7pa35 | CloudTrail | `AttachUserPolicy` (`userName` `svc-artifact-sync`, `policyArn` `arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly`, S45) by the same pipeline session, from the NAT address | r7pa11 | A role session, from the same address, attaching an AWS managed policy to a workload's user: the shape of the grant. Read-only, named in the change, by the pipeline (R8) |
| r7pa20 | CloudTrail | `GetCallerIdentity` by `svc-artifact-sync` with the new key, from the build runner | r7pa15 | The rotated key's first use, by its own user, from inside the VPC |
| r7pa33 | CloudTrail | `ListSecrets` by `svc-artifact-sync`, from the build runner | r7pa29 | The sync job finding its secrets at the start of a run (R2) |
| r7pa34 | CloudTrail | `GetSecretValue` (`secretId` `prod/platform/artifact-signing-key`) by `svc-artifact-sync`, from the build runner | r7pa30, r7pa31 | The job this secret exists for. The planted key reads the same secret later, from outside (R2) |
| r7pa36 | office firewall | URL record: a desk, its user, `sts.<home Region>.amazonaws.com`, port 443, allowed | | An engineer's laptop talking to AWS: ordinary. It is the one record that names a desk at the moment of r7pa24 (R4) |
| r7pa24 | CloudTrail | `GetCallerIdentity` by `svc-ami-bake`, same key, from the office egress, AWS CLI on macOS | r7pa04 | Not the intruder: the company's own office. It is also the story's one sign that the key had left the build runner |

`RunInstances`, the service `AssumeRole`, `TerminateInstances`, `CreateAccessKey`, `AttachUserPolicy`, `GetRole`,
`ListInstanceProfiles`, `ListSecrets`, `GetSecretValue` and `GetCallerIdentity` each have the same request and
response field sets on their rows, and the same severity (`GetCallerIdentity` is low on all six of its rows). The
round test no longer checks a fixed list: it takes every operation that has a row on both sides. What separates a pair: `sourceIPAddress` (private with a VPC
endpoint, the NAT address or the office, against an outside address), `userAgent`, the profile ARN, whose key is made
and who uses it next, the change request, and what the instance's session does next.

In the console fields, every row of an IAM user that is a workload carries the user (`svc-ami-bake@...`), as the
companies' own workload rows do; a role session carries none, like the companies' own Terraform and pipeline-role rows.

## 5. The pivots

| Pivot | Value | Appears in |
|---|---|---|
| Build user's access key | `AKIAV3HN8QT6WEXAMPLE` | r7pa01, r7pa23, r7pa18, r7pa24, r7pa04 to r7pa07, r7pa21, r7pa22, r7pa09, r7pa08 (GuardDuty), r7pa25, r7pa27, r7pa13, r7pa14, r7pa28 (GuardDuty) |
| Attacker address | 192.0.2.118 | every row of that key from r7pa04 on, and the findings r7pa08 and r7pa28 with one place and one network |
| Instance id | `i-0a7d3f91c2e84b6d5` | r7pa09 (response), r7pa10 (`roleSessionName`), r7pa26 and r7pa11 (`userIdentity.arn`, `principalId`), r7pa12 (GuardDuty `principalId`), r7pa13 |
| Passed role | `platform-admin-automation` | r7pa21, r7pa22 (`roleName`), r7pa09 (profile ARN), r7pa10 (`roleArn`), r7pa26, r7pa11 (`sessionIssuer`), r7pa12 |
| Instance session key | `ASIAT6QX9LB2NEXAMPLE` | r7pa10 (`responseElements.credentials.accessKeyId`), r7pa26, r7pa11, r7pa12 |
| Session creation time | the time of r7pa10 | r7pa10 (`eventTime`), r7pa26 and r7pa11 (`sessionContext.attributes.creationDate`) |
| Time of the call a finding describes | the call's time | r7pa07 and r7pa08, r7pa11 and r7pa12, r7pa14 and r7pa28 (`service.eventFirstSeen`) |
| The VPC's NAT address | 198.51.100.61 | r7pa16, r7pa17, r7pa19, r7pa35 (look-alikes), r7pa11, r7pa12. No ticket names it |
| Private then NAT, one session | the session's key | bake instance: r7pa03 (private), r7pa17 (NAT). Launched instance: r7pa26 (private), r7pa11 (NAT) |
| Pipeline session | `ASIAW4GT7PD2QEXAMPLE`, session `pipeline-7733` | r7pa19, r7pa35 |
| The signing secret | `prod/platform/artifact-signing-key` | r7pa34 (its own job), r7pa31 (the planted key) |
| STS endpoint of the home Region | `sts.<Region>.amazonaws.com` | r7pa36 (the firewall's URL), r7pa24 (`tlsDetails.clientProvidedHostHeader`) |
| The engineer behind both changes | the company's IT seat, on that seat's own machine (rocketstack `LAP-015`, globallogis `WS-GL-DEV-03`, quantumbank `WKS-QB-020`); no row of the shift puts another person on it (QA run 4, F1) | r7pa00 and r7pa32 (`requested_by`), r7pa36 (the desk's user and host) |
| Subnet and security group | `subnet-0b61d4e8a27c935f1`, `sg-0d52a7c9e41b6f380` | r7pa01, r7pa09 |
| Escalated user | `svc-ami-bake` | caller of r7pa09, subject of r7pa25 and r7pa27, target of r7pa11, caller of r7pa14 |
| The refused and answered question | `ListAttachedUserPolicies`, `userName` `svc-ami-bake` | r7pa25 (`AccessDenied`), r7pa27 |
| New administrator key | `AKIAE4WK7ZD9REXAMPLE` | r7pa14 (response), r7pa15, r7pa29, r7pa30, r7pa31 |
| Second outside address | 192.0.2.119 | r7pa15, r7pa29, r7pa30, r7pa31 |
| Bake instance id (look-alike) | `i-04c9e2b7a1f63d80e` | r7pa01, r7pa02, r7pa03, r7pa17, r7pa23, r7pa18 |
| Bake session key (look-alike) | `ASIAK8DM3RW7PEXAMPLE` | r7pa02, r7pa03, r7pa17 |
| Rotated key (look-alike) | `AKIAQ7MB4XN2SEXAMPLE` | r7pa19 (response), r7pa20, r7pa33, r7pa34 |

## 6. Roles in the team

- **Tier-1** should notice the GuardDuty Discovery finding (Low) on a build key, then the PrivilegeEscalation (Medium)
  and Persistence (Medium) findings. The traps: the bake's own launch, image and termination by the same key sit
  earlier in the feed under an approved change; a key is made for another user and a managed policy is attached to
  it by the pipeline, under a second change that is still open; a job reads the signing secret; the build key is
  seen from the office; and the second finding names a role session calling from an Amazon address.
- **Tier-2** should establish the chain: the key at a public address abroad, the refused `ListUsers`, the two reads
  of the administrative role, the launch with that role's profile and with user data, EC2's `AssumeRole` with the
  instance id as session name, the session's two calls, and the question about the key's own user that is refused
  before the grant and answered after it.
- **Tier-3** should confirm scope and mechanism: every row of the instance session key (two, both from inside the
  VPC, so no credential exfiltration finding exists), the user's rows after the grant, every row of the planted key
  (the listing and the two secrets it read), what cannot be recovered (the user data, the secrets' use elsewhere),
  the root cause (the user may pass any role) and the exposure (the key was in use outside the build runner: r7pa24,
  with the desk and the engineer the firewall names in r7pa36 as the first person to ask).
- **SOC Manager** will be asked to approve: deactivating the planted key of `ops-breakglass` and the key of
  `svc-ami-bake`, detaching `AdministratorAccess` from `svc-ami-bake`, revoking sessions of
  `platform-admin-automation`, and rotating the two secrets that were read. Hard calls: `svc-ami-bake` is the weekly
  bake (a real change is open, CHG0064102); a key rotation change (CHG0064109) is open while a key is planted, for
  another user and by another caller; `ops-breakglass` is the break-glass administrator, so only the planted
  key may go, not the account; rotating the ledger database secret and the artifact signing key interrupts billing
  and releases; and whether to rotate every secret the listing showed or only the two that were read.

**No team message of its own (QA run 4, F6).** A Team Training story cannot carry an authored inject. The story
format (`AiStoryDef`, `AttackStory`) has rows only, and the session's team messages are drawn by the engine from
its own lists (`src/lib/team/msel.ts`: a help-desk ticket, an announcement, a false lead and a twist built from the
session's hosts), not from the story. A message that forces the containment and notification call for this
incident (release engineering asking whether the signed release can ship after the signing key was read) needs a
per-story inject slot in the engine, its expected response in the scoring, and a place in the variety history. That
is an engine feature, not a story edit, and it was not built here.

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
| look-alike | r7pv00 | ServiceNow change CHG0064087, "Nightly ETL: read access to the curated orders bucket" | | The approved policy change, with its plan in `description` |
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
