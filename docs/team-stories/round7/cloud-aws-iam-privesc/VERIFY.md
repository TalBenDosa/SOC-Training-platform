# AWS IAM privilege escalation: verification

Stories: `cloud-aws-iam-privesc-passrole-instance` (team) and `cloud-aws-iam-privesc-policy-version` (solo).
Sources S1 ... S47 are in `evidence.json`. The rows as a trainee reads them are in Appendix B, produced by
building the team timeline with the story pinned (`buildTeamTimeline("rocketstack", "hard", "verify-cloud-aws-iam-privesc-passrole-instance", <team id>)`)
and passing each story row through the native renderer the feed uses (`nativeView`). The story grew after the third
QA run, so row numbers no longer compare with the testers' pack of that run.

This document describes the story after three QA runs (2026-11-29 twice, 2026-11-30; five blind testers each). Each
run's findings have a section below with what was done.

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

### Rows added after QA run 3 (level 1)

| Row | Operation | Would this source record it, and in this form? |
|---|---|---|
| r7pa32 | `change_request` | Same record as r7pa00: the Table API fields of the repository card, with the plan in `description`, `type` normal, `approval` approved, a window and the requester |
| r7pa35 | `AttachUserPolicy` | The same call as r7pa11 (S11): `requestParameters {userName, policyArn}`, response null, a management write event of IAM in us-east-1. The policy is a real AWS managed policy, named and spelled as its reference page has it, and attachable to users (S45) |
| r7pa33 | `ListSecrets` | As r7pa29: a management read event of Secrets Manager, null request, no response (S43: `responseElements` is null for read-only APIs). From a private address, so the record carries a VPC endpoint id |
| r7pa34 | `GetSecretValue` | As r7pa30 (S39): request `secretId`, response null |
| r7pa36 | firewall URL record | The office firewall of each company's stack (FortiGate web filter log, Cisco FTD connection event, PAN-OS URL log), rendered by the stack's own native module from one authored row. The destination host is the STS endpoint of the company's home Region (S46), the same name the CloudTrail record of the call prints in `tlsDetails.clientProvidedHostHeader`. The record's URL and method imply an inspected session (`unverified`) |
| every CloudTrail and GuardDuty row | (no console location) | S43: a CloudTrail record has no field for the place of `sourceIPAddress`. S44: GuardDuty's `remoteIpDetails` has `country`, `city`, `geoLocation`, `organization`. The findings keep them; the console block is gone |

## Level 2: the logs as a story (team)

Read from Appendix B, top to bottom, as each role would. This section describes the story after QA run 3.

**Can a Tier-1 find the first sign without knowing the answer, and is the look-alike a real trap?** The first alert is
the GuardDuty Discovery finding (Low) on the build key. Before it the feed shows the same key launching an instance,
registering an image and ending the instance under an approved change, a pipeline run under a second change making a
key for another user, attaching a managed policy to it and that user's job listing the secrets and reading one, a
desk at the office talking to STS, and the same key calling from the office. None of the look-alikes differs from its
attack twin in fields or severity (the round test asserts it for every operation that has both), and no console
field exists on one side only (the tell check, `src/lib/qa/teamStoryTells.test.ts`, asserts it against the
look-alikes and against the feed's ordinary rows on all three companies). In the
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
pipeline's two calls, the inventory's, the bake instance's and the launched instance's IAM calls, and in the
finding. No ticket names it. The firewall's STS host name is the host name of the CloudTrail record of the office
call, on each company's own Region. The office egress on r7pa24 is the address the company's own office rows show. IAM records are in us-east-1,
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

## QA run 3 of 2026-11-30: every finding and its outcome

Report: `research/scenario-qa/QA-REPORT-aws-passrole-instance-run3.md`; pack and tester outputs in
`C:\dev\soc-qa\aws-passrole-r3\`.

| # | Finding | Outcome |
|---|---|---|
| R1 | The console `geo` block exists on 17 of 21 attack rows, on no look-alike row, on one background row in 89 | Confirmed, and reproduced by the new tell check before the fix on all four team stories of the round. Fixed by taking the place off the console for every CloudTrail and GuardDuty row of rounds 6 and 7 that the shared helper placed: the place is written in the finding's `remoteIpDetails` only (S43, S44). The other option (a location on every row with a public address) was rejected: CloudTrail has no such field, and background rows would have needed it too |
| R2 | The intruder's secret reads are high, the benign ones informational and low | Confirmed against the pool's `GetSecretValue` (informational) and round 6's batch read (low), which are not this story's rows. Fixed inside the story by the rule of the earlier rounds: a look-alike of the same call at the same severity (r7pa33 `ListSecrets` medium, r7pa34 `GetSecretValue` high). The round test now compares severity and shape for every operation that has a row on both sides, in every story of the round. The pool row stays informational |
| R3 | The bake's change plan explains the NAT path | Fixed: the sentence is gone. No record was added to replace it: a fourth look-alike row from the address exists anyway (r7pa35), and both instance sessions show private then NAT |
| R4 | The leak hint leads nowhere | One record added in a source all three stacks have: the office firewall (r7pa36), a desk, its user and the STS endpoint, a moment before the call. An endpoint process row was rejected: the client string says macOS, and a macOS process row cannot be dealt to a company with no Mac (the engine keeps a story off a company that lacks a host of the OS a row shows) |
| R5 | The benign key creation cannot be cleared | It has its own change request now (r7pa32, CHG0064109), marked as a look-alike; no look-alike explanation cites the number |
| R6 | Change windows close 2 and 12 seconds after the work | The bake's window now closes about 70 seconds after the builder is terminated; the second change stays open past the end of the story. What a story can set, and what it cannot, is in STORY.md section 3 |
| R7 | `AssumeRole` rendered `readOnly: false` | Not changed: an open decision for the owner (the gate `awsChecks.ts` expects false) |
| R8 | No benign twin for the admin grant | Added: r7pa35, the pipeline's role attaching `AmazonEC2ContainerRegistryReadOnly` to the user it has just made a key for, from the same address, at the same severity, under CHG0064109. The pool's read-only attach that earlier packs showed is `AttachRolePolicy` (another call, severity low) and is drawn only by some seeds; it was not in the run 3 pack |

Rejected or limited, with the reason:

- A second record that states what the shared address is (considered for R3) was not written: no CloudTrail call of
  an ordinary day prints a NAT gateway's public address, and a creation record from long ago would be an explanation
  in disguise.
- The firewall record is 10 to 20 seconds before the CloudTrail call in the feed (authored two seconds): the feed's
  pace, not the story's.
- The Okta travel row with Dublin and Israel (run 3, background): not touched. It was checked whether the geo
  changes of the second round altered it: no. The row is the engine's own false positive (`fpa_travel`), its city and
  country come from `fpAlerts.ts`, and the Okta module falls back to the head-office country because its country
  table has no Ireland; none of `fpAlerts.ts`, `okta.ts`, `_identity-common.ts` was changed by 6c3d7c8f or since.
  It is absent from the first two packs because those seeds did not draw it.

### The tell check

`src/lib/qa/teamStoryTells.ts` and its test build the team timeline with each Team Training story of the round
pinned, on each of its companies, and compare the story's attack rows with its look-alike rows and with the feed's
ordinary rows of the same product: console field names, native record paths, access key suffix, user agent length
class, severity per operation. Before the fixes it failed on all twelve story and company pairs (the `geo` block on
every one; severity of `GetSecretValue` on two stories and of `GetObject` on one). It passes now. What it lets
stand is listed in the test with a reason each; one item is marked as owed elsewhere (the engine's own
false-positive GuardDuty finding has no user agent, the stories' findings do).

## QA run 4 of 2026-11-30: every finding and its outcome

Fourth blind run: no structural tell, three story fixes owed (F1 to F3), one request (F6). F4 and F5 stay as they
were, for the reasons of the earlier rounds. No row was added or removed: the story has 37 rows.

| # | Finding | Outcome |
|---|---|---|
| F1 | The firewall row names j.lee on LAP-003, the EDR rows of the same shift name s.amir there | Cause: RocketStack's IT seat (`companyProfilesMeta.ts`) sat j.lee at LAP-003, a laptop the company's own endpoint rows give to s.amir. The story draws person and machine from the seat together, so the seat was wrong, not the draw. The seat is now j.lee at LAP-015, a MacBook no other row names. A second cause, found while checking the other seeds: when a story's rows name a seat's machine, the engine's benign-positive alerts and the false lead still drew that seat's person and sat them at a free laptop (j.lee running a scanner on LAP-007, LAP-012, LAP-DEV-12 or WS-ENG-3301; c.becker on WS-LOG-045; l.brunner on LAP-QB-4471). Both now pass over a person whose own machine is already in the shift (`fpAlerts.ts`, `msel.ts`). A new test (`src/lib/sim/companySeats.test.ts`) fails when a seat's machine has another main user in the company's own rows; globallogis and quantumbank had no such conflict |
| F2 | The firewall row is 22 seconds before the call it should match | The pair is kept at its authored distance in the team timeline (STORY.md section 3). In 18 rendered timelines (three companies, six seeds each) the call is the row after the firewall record and 1.8 seconds later. The verdict of both rows is unchanged (look-alike, a hint). No process record on the laptop was added: the reason of run 3 (R4) holds |
| F3 | The key rotation's change does not cover the signing-key read | The plan (`description` of CHG0064109) now has a verification step: one sync run on the build runner with the new key, which confirms the caller identity, lists the secrets and reads `prod/platform/artifact-signing-key` to sign a test artifact. It states what is planned and nothing about what it means. The intruder's read of the same secret is by another user, another key and from outside, so the plan does not cover it |
| F4 | No private address in the `RunInstances` response | Not changed (engine re-homing limit, STORY.md section 3) |
| F5 | No Describe calls before the launch, no paired KMS Decrypt | Not changed: still no primary-source record to copy (`unverified`) |
| F6 | No team message forces a containment or notification decision | Not built: a Team Training story cannot carry its own inject (STORY.md section 6). Reported as an engine feature to decide on |

### Level 2 again, for the three changed points

- **The laptop.** rocketstack, hard, the run 4 seed: LAP-015 appears on one row (the firewall record, user j.lee,
  172.16.10.15). LAP-003 appears on three rows, none of them the story's: the endpoint alert with s.amir and two DNS
  rows with no user. j.lee is on no other workstation in any of the six rocketstack seeds, c.becker and l.brunner on
  none in theirs (l.brunner's sign-in to the privileged access server and c.becker's rows on the domain controller
  are an administrator's own work on servers).
- **The pair.** Firewall record 08:05:06, user j.lee, host `sts.us-east-1.amazonaws.com`; CloudTrail
  `GetCallerIdentity` `eventTime` 08:05:08, from the office egress, `clientProvidedHostHeader`
  `sts.us-east-1.amazonaws.com`, the build user's key, a macOS client. The order is physically possible (the session
  opens, then the call is recorded) and the distance is what a request takes. What it still does not prove is in
  STORY.md section 3: any STS call from that desk leaves the same firewall record.
- **The change.** A Tier-1 can now clear r7pa20, r7pa33 and r7pa34 from the ticket: the user is the one the plan
  names, the key is the one r7pa19 minted under the same change, the address is the build runner, the secret is the
  one the plan names, and the rows fall inside the window. The plan does not name `ops-breakglass`, the second
  secret, or an outside address.
- **Still open on the other two companies.** The call's client string says macOS on every company (one authored
  row); on globallogis and quantumbank the IT seat's desk is a Windows machine. Known since run 3 (R4), not changed.

## Appendix A: where the story is offered

`teamStoryPool` per company and difficulty, and for a named organisation per Environment:

```
POOL rocketstack easy: in pool = false; solo in pool = false
POOL rocketstack medium: in pool = false; solo in pool = false
POOL rocketstack hard: in pool = true; solo in pool = false
POOL globallogis easy: in pool = false; solo in pool = false
POOL globallogis medium: in pool = false; solo in pool = false
POOL globallogis hard: in pool = true; solo in pool = false
POOL quantumbank easy: in pool = false; solo in pool = false
POOL quantumbank medium: in pool = false; solo in pool = false
POOL quantumbank hard: in pool = true; solo in pool = false
NAMED ORG env aws medium: in pool = false
NAMED ORG env aws hard: in pool = true
NAMED ORG env azure+aws medium: in pool = false
NAMED ORG env azure+aws hard: in pool = true
NAMED ORG env azure+linux medium: in pool = false
NAMED ORG env azure+linux hard: in pool = false
```

## Appendix B: the team story as the trainee reads it (rocketstack, hard, story pinned)

Each block is one feed row of the story (37 rows): its id, its place and time in the feed, the product, the severity
shown, the expected verdict and technique, the feed's own line, the console fields, then the native record the row
opens to. Times are the session's (the engine re-times the story), outside addresses are the session's draw.

### r7pa00 · row 17 · T+2:52 · ServiceNow ITSM · informational · benign 

Feed line: Ticket CHG0064102 (Implement): Weekly golden image bake, platform build

Console fields: `{"user_email":"j.lee@rocketstack.io"}`

```json
{
 "result": {
  "sys_id": "5f2958efb205d570b450be3805b4d0bf",
  "number": "CHG0064102",
  "sys_class_name": "change_request",
  "state": "-1",
  "active": "true",
  "short_description": "Weekly golden image bake, platform build",
  "description": "Weekly rebuild of the golden machine image. The build runner starts one builder instance in the build subnet with the bake's own instance profile, the bake script hardens and updates it, the runner registers the image and removes the builder. Back-out: keep last week's image as the launch default.",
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
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/3441273c604b4751ac901670106d503f",
   "value": "3441273c604b4751ac901670106d503f"
  },
  "start_date": "2026-01-01 07:52:51",
  "end_date": "2026-01-01 08:05:17",
  "opened_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/3441273c604b4751ac901670106d503f",
   "value": "3441273c604b4751ac901670106d503f"
  },
  "opened_at": "2025-12-30 08:02:51",
  "sys_created_on": "2025-12-30 08:02:51",
  "sys_created_by": "j.lee",
  "sys_updated_on": "2026-01-01 08:02:51",
  "sys_updated_by": "j.lee",
  "sys_mod_count": "2",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}
```

### r7pa01 · row 18 · T+3:01 · AWS CloudTrail · medium · benign 

Feed line: svc-ami-bake called RunInstances

Console fields: `{"src_ip":"172.16.10.27","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:03:00Z",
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
  "requestId": "daadcf67-b2fd-4866-9fb7-df2ce7379ce5",
  "reservationId": "r-ccdc40a70a3dedddb",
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
 "requestID": "c4f31b99-ab06-4bf5-91b7-495a796a18b3",
 "eventID": "7f7c0804-1cbd-4ef5-a130-17bb0cd5e94b",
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

### r7pa02 · row 19 · T+3:10 · AWS CloudTrail · low · benign 

Feed line: ec2.amazonaws.com called AssumeRole

Console fields: `{}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:03:10Z",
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
   "expiration": "Jan 1, 2026 9:03:10 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA0DFE2F56E8762E472:i-04c9e2b7a1f63d80e",
   "arn": "arn:aws:sts::677005474693:assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e"
  }
 },
 "requestID": "3055afd2-be37-4485-8aeb-9e97f9f36688",
 "eventID": "9f780f75-334f-4896-a856-271580c23de3",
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

### r7pa16 · row 20 · T+3:22 · AWS CloudTrail · medium · benign 

Feed line: iam-inventory-reader (nightly-inventory) called ListInstanceProfiles

Console fields: `{"src_ip":"198.51.100.61"}`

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
 "eventTime": "2026-01-01T08:03:21Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListInstanceProfiles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.1.109-118.189.amzn2023.x86_64 md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard Botocore/1.35.36",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "0b9a69d2-5c55-4ddc-8f10-a5b76e571eac",
 "eventID": "a702a9b4-b000-4c62-90f5-43b882fcfcae",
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

### r7pa03 · row 21 · T+3:34 · AWS CloudTrail · low · benign 

Feed line: ami-bake-instance (i-04c9e2b7a1f63d80e) called GetCallerIdentity

Console fields: `{"src_ip":"172.16.10.31"}`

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
    "creationDate": "2026-01-01T08:03:10Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:03:33Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.31",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "c62c7b99-b949-4990-9c2f-8025718cffb7",
 "eventID": "84edb489-a9d4-42b0-bfe0-64ae62591f25",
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

### r7pa17 · row 22 · T+3:44 · AWS CloudTrail · low · benign 

Feed line: ami-bake-instance (i-04c9e2b7a1f63d80e) called GetRole

Console fields: `{"src_ip":"198.51.100.61"}`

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
    "creationDate": "2026-01-01T08:03:10Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:03:44Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "GetRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#iam.get-role",
 "requestParameters": {
  "roleName": "ami-bake-instance"
 },
 "responseElements": null,
 "requestID": "d1d99718-d25d-4f35-ae26-1a9f88b65ed4",
 "eventID": "0760f68b-ac02-473c-95bc-ce28e42daf1e",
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

### r7pa23 · row 23 · T+3:56 · AWS CloudTrail · medium · benign 

Feed line: svc-ami-bake called CreateImage

Console fields: `{"src_ip":"172.16.10.27","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:03:55Z",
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
 "requestID": "dd547ed4-db5c-42e6-9233-927f2dc064db",
 "eventID": "3d620e35-fcb0-4455-beaf-a9d7d34a3281",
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

### r7pa18 · row 24 · T+4:06 · AWS CloudTrail · medium · benign 

Feed line: svc-ami-bake called TerminateInstances

Console fields: `{"src_ip":"172.16.10.27","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:04:05Z",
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
 "requestID": "d6b629f6-d4cb-485d-96c2-285f1105e632",
 "eventID": "d58a0834-7374-4d01-a7b0-1ac8bfd8dd47",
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

### r7pa32 · row 25 · T+4:18 · ServiceNow ITSM · informational · benign 

Feed line: Ticket CHG0064109 (Implement): Artifact sync user: key rotation and registry read access

Console fields: `{"user_email":"j.lee@rocketstack.io"}`

```json
{
 "result": {
  "sys_id": "de9dfa4b7e0927beccca56cc2cd54c5f",
  "number": "CHG0064109",
  "sys_class_name": "change_request",
  "state": "-1",
  "active": "true",
  "short_description": "Artifact sync user: key rotation and registry read access",
  "description": "Quarterly rotation of the access key of the artifact sync user svc-artifact-sync, and read access to the container registry for the same user. The platform pipeline creates the new access key and stores it in the pipeline's secret store, and attaches the AWS managed policy AmazonEC2ContainerRegistryReadOnly so the sync job can mirror base images. The sync job on the build runner switches to the new key on its next run. Verification after the pipeline run: one sync run on the build runner with the new key, which confirms the caller identity, lists the secrets and reads the artifact signing key prod/platform/artifact-signing-key to sign a test artifact. The old key is deactivated after two days of clean sync runs, which closes the change. Back-out: keep the old key active and detach the policy.",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "approval": "approved",
  "assignment_group": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user_group/9d3b135f939e466003d68c14d14ba252",
   "value": "9d3b135f939e466003d68c14d14ba252"
  },
  "type": "normal",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/3441273c604b4751ac901670106d503f",
   "value": "3441273c604b4751ac901670106d503f"
  },
  "start_date": "2026-01-01 08:04:08",
  "end_date": "2026-01-02 06:23:24",
  "opened_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/3441273c604b4751ac901670106d503f",
   "value": "3441273c604b4751ac901670106d503f"
  },
  "opened_at": "2025-12-29 08:57:51",
  "sys_created_on": "2025-12-29 08:57:51",
  "sys_created_by": "j.lee",
  "sys_updated_on": "2026-01-01 08:04:17",
  "sys_updated_by": "j.lee",
  "sys_mod_count": "5",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}
```

### r7pa19 · row 26 · T+4:29 · AWS CloudTrail · high · benign 

Feed line: platform-pipeline-apply (pipeline-7733) called CreateAccessKey

Console fields: `{"src_ip":"198.51.100.61","it_check":true}`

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
 "eventTime": "2026-01-01T08:04:28Z",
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
   "createDate": "Jan 1, 2026 8:04:28 AM"
  }
 },
 "requestID": "2d53d6ea-ea95-4056-94d8-a125ac7fcf11",
 "eventID": "c007bd59-2a38-40c8-a5c0-53565b69a72d",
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

### r7pa35 · row 27 · T+4:38 · AWS CloudTrail · high · benign 

Feed line: platform-pipeline-apply (pipeline-7733) called AttachUserPolicy

Console fields: `{"src_ip":"198.51.100.61","it_check":true}`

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
 "eventTime": "2026-01-01T08:04:38Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "AttachUserPolicy",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.61",
 "userAgent": "APN/1.0 HashiCorp/1.0 Terraform/1.9.6 (+https://www.terraform.io) terraform-provider-aws/5.73.0 (+https://registry.terraform.io/providers/hashicorp/aws) m/C aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/iam#1.37.2",
 "requestParameters": {
  "userName": "svc-artifact-sync",
  "policyArn": "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
 },
 "responseElements": null,
 "requestID": "83ce8d7a-c962-4b8f-baed-cbce619be49f",
 "eventID": "ef76aaea-6276-473e-891a-85722de20adb",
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

### r7pa20 · row 28 · T+4:49 · AWS CloudTrail · low · benign 

Feed line: svc-artifact-sync called GetCallerIdentity

Console fields: `{"src_ip":"172.16.10.27","user_email":"svc-artifact-sync@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:04:49Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "7dc53de2-217d-41c8-95fb-867f4ec3d8c6",
 "eventID": "437604ed-84ce-4d2b-bb2f-5e863af45124",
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

### r7pa33 · row 29 · T+5:01 · AWS CloudTrail · medium · benign 

Feed line: svc-artifact-sync called ListSecrets

Console fields: `{"src_ip":"172.16.10.27","user_email":"svc-artifact-sync@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:05:00Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "ListSecrets",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "a484a54a-5b4e-49b7-9533-3e037f6282f2",
 "eventID": "85189927-1c5c-4e4a-a0a0-27e1647fd8e8",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "secretsmanager.us-east-1.amazonaws.com"
 },
 "vpcEndpointId": "vpce-1da8b2a7597075ccf",
 "vpcEndpointAccountId": "677005474693"
}
```

### r7pa34 · row 30 · T+5:13 · AWS CloudTrail · high · benign 

Feed line: svc-artifact-sync called GetSecretValue

Console fields: `{"src_ip":"172.16.10.27","user_email":"svc-artifact-sync@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:05:12Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.27",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "secretId": "prod/platform/artifact-signing-key"
 },
 "responseElements": null,
 "requestID": "2374a36c-975c-4627-a9d8-6e1d5b91b788",
 "eventID": "67593ac4-d7ca-4737-9f29-53248be35866",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "secretsmanager.us-east-1.amazonaws.com"
 },
 "vpcEndpointId": "vpce-1da8b2a7597075ccf",
 "vpcEndpointAccountId": "677005474693"
}
```

### r7pa36 · row 31 · T+5:23 · Fortinet FortiGate · informational · benign 

Feed line: j.lee browsed to sts.us-east-1.amazonaws.com

Console fields: `{"hostname":"LAP-015","src_ip":"172.16.10.15","dst_ip":"198.51.100.90","dst_port":443,"protocol":"tcp","user_email":"j.lee@rocketstack.io","network":{"url":"https://sts.us-east-1.amazonaws.com/","domain":"sts.us-east-1.amazonaws.com","method":"POST","status":200,"bytes_in":4912,"bytes_out":1736},"_authored_source":"firewall","_authored_vendor":"Palo Alto Networks PAN-OS"}`

```json
{
 "date": "2026-01-01",
 "time": "08:05:22",
 "devname": "FGT-HQ-01",
 "devid": "FG200FTK60562309",
 "eventtime": 1767254722713000000,
 "tz": "+0000",
 "logid": "0317013312",
 "type": "utm",
 "subtype": "webfilter",
 "eventtype": "ftgd_allow",
 "level": "notice",
 "vd": "root",
 "policyid": 81,
 "poluuid": "c4b4a883-ccd9-4e30-a622-ecc03a284979",
 "policytype": "policy",
 "sessionid": 771495103,
 "user": "j.lee",
 "authserver": "ROCKETSTACK-FSSO",
 "srcip": "172.16.10.15",
 "srcport": 58293,
 "srccountry": "Reserved",
 "srcintf": "port2",
 "srcintfrole": "lan",
 "dstip": "198.51.100.90",
 "dstport": 443,
 "dstcountry": "United States",
 "dstintf": "port1",
 "dstintfrole": "wan",
 "proto": 6,
 "service": "HTTPS",
 "hostname": "sts.us-east-1.amazonaws.com",
 "profile": "Corp-WebFilter",
 "action": "passthrough",
 "reqtype": "direct",
 "url": "https://sts.us-east-1.amazonaws.com/",
 "sentbyte": 1736,
 "rcvdbyte": 4912,
 "direction": "outgoing",
 "msg": "URL belongs to an allowed category in policy",
 "method": "domain",
 "cat": 52,
 "catdesc": "Information Technology"
}
```

### r7pa24 · row 32 · T+5:25 · AWS CloudTrail · low · benign 

Feed line: svc-ami-bake called GetCallerIdentity

Console fields: `{"src_ip":"198.51.100.220","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:05:24Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.220",
 "userAgent": "aws-cli/2.17.60 md/awscrt#0.21.2 ua/2.0 os/macos#23.6.0 md/arch#arm64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "cb8d96ba-d76d-4a1f-8ebf-bb0ef3354d48",
 "eventID": "509b12fe-3319-44e0-a82a-edb14fea80a1",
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

### r7pa04 · row 34 · T+5:52 · AWS CloudTrail · low · tp T1078.004

Feed line: svc-ami-bake called GetCallerIdentity

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:05:52Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "a0a7a17a-b341-4385-9a55-2bd9bcbf2348",
 "eventID": "32147b3a-59ad-4783-a910-3ec7ec8729cd",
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

### r7pa05 · row 35 · T+6:04 · AWS CloudTrail · low · tp T1087.004

Feed line: svc-ami-bake called ListUsers

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:06:03Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListUsers",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-users",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "4abfaf21-bb4b-43ae-a942-353f3804d610",
 "eventID": "d8ec71ad-f07f-4a74-b12b-d7fb01f7bb2d",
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

### r7pa06 · row 36 · T+6:13 · AWS CloudTrail · medium · tp T1087.004

Feed line: svc-ami-bake called ListRoles

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:06:13Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListRoles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-roles",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "169beaee-92b1-43ca-87fe-68287977d20d",
 "eventID": "b2b76d74-ee8b-496f-9425-37bbbee6094f",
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

### r7pa07 · row 37 · T+6:24 · AWS CloudTrail · medium · tp T1087.004

Feed line: svc-ami-bake called ListInstanceProfiles

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:06:23Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListInstanceProfiles",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-instance-profiles",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "0d82add8-d6d1-4647-ae31-86312bd6dbd6",
 "eventID": "23c24c5d-53e9-4d26-b8f0-96bfbc4126ca",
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

### r7pa21 · row 38 · T+6:36 · AWS CloudTrail · low · tp T1069.003

Feed line: svc-ami-bake called GetRole

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:06:35Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "GetRole",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.get-role",
 "requestParameters": {
  "roleName": "platform-admin-automation"
 },
 "responseElements": null,
 "requestID": "e97e5b59-40ed-44ed-9098-14c72b9295e7",
 "eventID": "1a8a27e6-e1d2-48ee-9943-b1b2b5ee458e",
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

### r7pa22 · row 39 · T+6:48 · AWS CloudTrail · low · tp T1069.003

Feed line: svc-ami-bake called ListAttachedRolePolicies

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:06:47Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListAttachedRolePolicies",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-attached-role-policies",
 "requestParameters": {
  "roleName": "platform-admin-automation"
 },
 "responseElements": null,
 "requestID": "104e128d-4696-4303-af13-cda6926128cb",
 "eventID": "dea89dfe-63fd-439e-a1b3-d00c99fec876",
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

### r7pa09 · row 40 · T+6:59 · AWS CloudTrail · medium · tp T1548.005

Feed line: svc-ami-bake called RunInstances

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:06:59Z",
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
  "requestId": "14f358b3-f4ff-4917-9173-d24a7d527560",
  "reservationId": "r-867b062937bd85b92",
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
 "requestID": "5c2a853d-0b84-4785-bfdb-bbd5cf86cddb",
 "eventID": "f4455f0a-aa26-4ffd-9759-1af2ef640443",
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

### r7pa10 · row 41 · T+7:12 · AWS CloudTrail · low · tp T1548.005

Feed line: ec2.amazonaws.com called AssumeRole

Console fields: `{}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AWSService",
  "invokedBy": "ec2.amazonaws.com"
 },
 "eventTime": "2026-01-01T08:07:11Z",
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
   "expiration": "Jan 1, 2026 9:07:11 AM"
  },
  "assumedRoleUser": {
   "assumedRoleId": "AROA04FB8B756D31FA059:i-0a7d3f91c2e84b6d5",
   "arn": "arn:aws:sts::677005474693:assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5"
  }
 },
 "requestID": "3abb93e9-165f-4e27-9a06-a2c8fe79a156",
 "eventID": "044f3f29-e83f-4d4f-809a-15d03cefcd7b",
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

### r7pa08 · row 43 · T+7:35 · AWS GuardDuty · low · tp T1087.004

Feed line: Alert: Discovery:IAMUser/AnomalousBehavior

Console fields: `{"src_ip":"192.0.2.192","mitre_technique":"T1087.004","mitre_tactic":"Discovery","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "ce057924be817e05cd10bc3ae152b3c5",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/ce057924be817e05cd10bc3ae152b3c5",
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
  "eventFirstSeen": "2026-01-01T08:06:23.620Z",
  "eventLastSeen": "2026-01-01T08:06:23.620Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:07:34.535Z",
 "updatedAt": "2026-01-01T08:07:34.535Z",
 "title": "An API commonly used to discover resources was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Discovery (anomalous behavior)."
}
```

### r7pa25 · row 44 · T+7:47 · AWS CloudTrail · low · tp T1069.003

Feed line: svc-ami-bake called ListAttachedUserPolicies

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:07:47Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListAttachedUserPolicies",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-attached-user-policies",
 "requestParameters": {
  "userName": "svc-ami-bake"
 },
 "responseElements": null,
 "requestID": "b49e1970-9654-49bb-8600-fddd67abe1e3",
 "eventID": "d25ef321-58ec-499c-b443-65bc05e2a2ce",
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

### r7pa26 · row 46 · T+7:59 · AWS CloudTrail · low · tp T1078.004

Feed line: platform-admin-automation (i-0a7d3f91c2e84b6d5) called GetCallerIdentity

Console fields: `{"src_ip":"172.16.10.44"}`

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
    "creationDate": "2026-01-01T08:07:11Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:07:58Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.44",
 "userAgent": "aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#sts.get-caller-identity",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "b8c7be80-8151-4ed6-a4dc-6d1df0918762",
 "eventID": "8dc3cd18-4410-43c9-ae95-7d07a94a1e2f",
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

### r7pa11 · row 50 · T+8:31 · AWS CloudTrail · high · tp T1098.003

Feed line: platform-admin-automation (i-0a7d3f91c2e84b6d5) called AttachUserPolicy

Console fields: `{"src_ip":"198.51.100.61","it_check":true}`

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
    "creationDate": "2026-01-01T08:07:11Z",
    "mfaAuthenticated": "false"
   },
   "ec2RoleDelivery": "2.0"
  }
 },
 "eventTime": "2026-01-01T08:08:31Z",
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
 "requestID": "324027c3-3377-4af0-be3a-5384b92fdd82",
 "eventID": "11e7d817-7d76-470d-bf44-3d266a578c20",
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

### r7pa27 · row 51 · T+8:42 · AWS CloudTrail · low · tp T1069.003

Feed line: svc-ami-bake called ListAttachedUserPolicies

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:08:42Z",
 "eventSource": "iam.amazonaws.com",
 "eventName": "ListAttachedUserPolicies",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.192",
 "userAgent": "aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#iam.list-attached-user-policies",
 "requestParameters": {
  "userName": "svc-ami-bake"
 },
 "responseElements": null,
 "requestID": "d60555cb-116a-4c14-a50a-2d1f404e96ed",
 "eventID": "b97d6efc-8a0b-42c5-b7d5-e346a4fa2443",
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

### r7pa13 · row 53 · T+9:01 · AWS CloudTrail · medium · tp T1578.003

Feed line: svc-ami-bake called TerminateInstances

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:09:01Z",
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
 "requestID": "d3c7f15f-e6ab-45fd-afc7-c3569d566964",
 "eventID": "19d4f19c-a717-4a98-8d22-62fa13893ff2",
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

### r7pa12 · row 54 · T+9:11 · AWS GuardDuty · medium · tp T1098.003

Feed line: Alert: PrivilegeEscalation:IAMUser/AnomalousBehavior

Console fields: `{"src_ip":"198.51.100.61","mitre_technique":"T1098.003","mitre_tactic":"Privilege Escalation","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "0c5c10cbc9fb702b98fe862428b7c7d0",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/0c5c10cbc9fb702b98fe862428b7c7d0",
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
  "eventFirstSeen": "2026-01-01T08:08:31.148Z",
  "eventLastSeen": "2026-01-01T08:08:31.148Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:09:10.684Z",
 "updatedAt": "2026-01-01T08:09:10.684Z",
 "title": "An API commonly used to obtain high-level permissions to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as PrivilegeEscalation (anomalous behavior)."
}
```

### r7pa14 · row 56 · T+9:30 · AWS CloudTrail · high · tp T1098.001

Feed line: svc-ami-bake called CreateAccessKey

Console fields: `{"src_ip":"192.0.2.192","user_email":"svc-ami-bake@rocketstack.io","it_check":true}`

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
 "eventTime": "2026-01-01T08:09:29Z",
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
   "createDate": "Jan 1, 2026 8:09:29 AM"
  }
 },
 "requestID": "2c4fc00c-bb51-4b52-87bb-8d35bb9f030f",
 "eventID": "d8d6cd5b-61f2-4b54-b06d-3b3d8f7c856e",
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

### r7pa28 · row 60 · T+10:13 · AWS GuardDuty · medium · tp T1098.001

Feed line: Alert: Persistence:IAMUser/AnomalousBehavior

Console fields: `{"src_ip":"192.0.2.192","mitre_technique":"T1098.001","mitre_tactic":"Persistence","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "fada5515ca4fbd79d5bc022e502e54cb",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/fada5515ca4fbd79d5bc022e502e54cb",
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
     "ipAddressV4": "192.0.2.192",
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
  "eventFirstSeen": "2026-01-01T08:09:29.562Z",
  "eventLastSeen": "2026-01-01T08:09:29.562Z",
  "archived": false,
  "count": 1
 },
 "severity": 5,
 "createdAt": "2026-01-01T08:10:13.107Z",
 "updatedAt": "2026-01-01T08:10:13.107Z",
 "title": "An API commonly used to maintain unauthorized access to an AWS environment was invoked in an anomalous way.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Persistence (anomalous behavior)."
}
```

### r7pa15 · row 61 · T+10:25 · AWS CloudTrail · low · tp T1078.004

Feed line: ops-breakglass called GetCallerIdentity

Console fields: `{"src_ip":"192.0.2.215","user_email":"ops-breakglass@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:10:25Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.215",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "ac4f1c66-4197-4818-b28f-4d295acc94cf",
 "eventID": "cb4faa41-615a-414d-b536-d9d60d503a2c",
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

### r7pa29 · row 62 · T+10:34 · AWS CloudTrail · medium · tp T1555.006

Feed line: ops-breakglass called ListSecrets

Console fields: `{"src_ip":"192.0.2.215","user_email":"ops-breakglass@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:10:34Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "ListSecrets",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.215",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "4f9e84a9-97ba-476b-9932-9b749eb91286",
 "eventID": "e6c7bd88-ca00-400b-ad2e-d6b49cc36b0d",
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

### r7pa30 · row 64 · T+10:56 · AWS CloudTrail · high · tp T1555.006

Feed line: ops-breakglass called GetSecretValue

Console fields: `{"src_ip":"192.0.2.215","user_email":"ops-breakglass@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:10:55Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.215",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": {
  "secretId": "prod/billing/ledger-db-admin"
 },
 "responseElements": null,
 "requestID": "4e8aa4d3-8a77-4f8c-9cce-7e5c3621c068",
 "eventID": "2b4ceeb8-8338-4e1c-a232-18a016a64407",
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

### r7pa31 · row 66 · T+11:18 · AWS CloudTrail · high · tp T1555.006

Feed line: ops-breakglass called GetSecretValue

Console fields: `{"src_ip":"192.0.2.215","user_email":"ops-breakglass@rocketstack.io"}`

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
 "eventTime": "2026-01-01T08:11:18Z",
 "eventSource": "secretsmanager.amazonaws.com",
 "eventName": "GetSecretValue",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.215",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": {
  "secretId": "prod/platform/artifact-signing-key"
 },
 "responseElements": null,
 "requestID": "fa57c802-58cc-4ed1-a675-8599afdff992",
 "eventID": "d84c3b72-5a41-4266-9f46-cae8f9cea22e",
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

## Appendix C: one line per rendered record, the team story on every company and the solo twin

T+minutes:seconds from the start of the shift for the team story; authored times for the solo twin (the
single-player feed re-times them per session). globallogis is in eu-central-1 and quantumbank in eu-central-2: IAM
records stay in us-east-1, the firewall's STS host name follows the Region.

TIMELINE rocketstack hard pinned: 133 feed rows, 37 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7pa00 | T+2:52 | ServiceNow | change_request CHG0064102: Weekly golden image bake, platform build; window 2026-01-01 07:52:51 to 2026-01-01 08:05:17 |  | |
| r7pa01 | T+3:01 | CloudTrail us-east-1 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 172.16.10.27 |
| r7pa02 | T+3:10 | CloudTrail us-east-1 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa16 | T+3:22 | CloudTrail us-east-1 | ListInstanceProfiles | AssumedRole assumed-role/iam-inventory-reader/nightly-inventory ASIAR5JN2VC8YEXAMPLE | 198.51.100.61 |
| r7pa03 | T+3:34 | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 172.16.10.31 |
| r7pa17 | T+3:44 | CloudTrail us-east-1 | GetRole ami-bake-instance | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 198.51.100.61 |
| r7pa23 | T+3:56 | CloudTrail us-east-1 | CreateImage | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 172.16.10.27 |
| r7pa18 | T+4:06 | CloudTrail us-east-1 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 172.16.10.27 |
| r7pa32 | T+4:18 | ServiceNow | change_request CHG0064109: Artifact sync user: key rotation and registry read access; window 2026-01-01 08:04:08 to 2026-01-02 06:23:24 |  | |
| r7pa19 | T+4:29 | CloudTrail us-east-1 | CreateAccessKey | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 |
| r7pa35 | T+4:38 | CloudTrail us-east-1 | AttachUserPolicy arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 |
| r7pa20 | T+4:49 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 172.16.10.27 |
| r7pa33 | T+5:01 | CloudTrail us-east-1 | ListSecrets | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 172.16.10.27 |
| r7pa34 | T+5:13 | CloudTrail us-east-1 | GetSecretValue prod/platform/artifact-signing-key | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 172.16.10.27 |
| r7pa36 | T+5:23 | fortigate | j.lee browsed to sts.us-east-1.amazonaws.com | j.lee@rocketstack.io LAP-015 | 172.16.10.15 to 198.51.100.90 |
| r7pa24 | T+5:25 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 198.51.100.220 |
| r7pa04 | T+5:52 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa05 | T+6:04 | CloudTrail us-east-1 | ListUsers (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa06 | T+6:13 | CloudTrail us-east-1 | ListRoles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa07 | T+6:24 | CloudTrail us-east-1 | ListInstanceProfiles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa21 | T+6:36 | CloudTrail us-east-1 | GetRole platform-admin-automation | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa22 | T+6:48 | CloudTrail us-east-1 | ListAttachedRolePolicies platform-admin-automation | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa09 | T+6:59 | CloudTrail us-east-1 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa10 | T+7:12 | CloudTrail us-east-1 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa08 | T+7:35 | GuardDuty us-east-1 sev 2 | Discovery:IAMUser/AnomalousBehavior (ListInstanceProfiles) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 (OVH SAS, Paris, France) |
| r7pa25 | T+7:47 | CloudTrail us-east-1 | ListAttachedUserPolicies (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa26 | T+7:59 | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 172.16.10.44 |
| r7pa11 | T+8:31 | CloudTrail us-east-1 | AttachUserPolicy arn:aws:iam::aws:policy/AdministratorAccess | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 |
| r7pa27 | T+8:42 | CloudTrail us-east-1 | ListAttachedUserPolicies | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa13 | T+9:01 | CloudTrail us-east-1 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa12 | T+9:11 | GuardDuty us-east-1 sev 5 | PrivilegeEscalation:IAMUser/AnomalousBehavior (AttachUserPolicy) | AssumedRole platform-admin-automation ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 (AMAZON-02, Ashburn, United States) |
| r7pa14 | T+9:30 | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 |
| r7pa28 | T+10:13 | GuardDuty us-east-1 sev 5 | Persistence:IAMUser/AnomalousBehavior (CreateAccessKey) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.192 (OVH SAS, Paris, France) |
| r7pa15 | T+10:25 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.215 |
| r7pa29 | T+10:34 | CloudTrail us-east-1 | ListSecrets | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.215 |
| r7pa30 | T+10:56 | CloudTrail us-east-1 | GetSecretValue prod/billing/ledger-db-admin | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.215 |
| r7pa31 | T+11:18 | CloudTrail us-east-1 | GetSecretValue prod/platform/artifact-signing-key | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.215 |

TIMELINE globallogis hard pinned: 201 feed rows, 37 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7pa00 | T+4:03 | ServiceNow | change_request CHG0064102: Weekly golden image bake, platform build; window 2026-01-01 07:54:02 to 2026-01-01 08:06:25 |  | |
| r7pa01 | T+4:12 | CloudTrail eu-central-1 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.50.10.27 |
| r7pa02 | T+4:22 | CloudTrail eu-central-1 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa16 | T+4:32 | CloudTrail us-east-1 | ListInstanceProfiles | AssumedRole assumed-role/iam-inventory-reader/nightly-inventory ASIAR5JN2VC8YEXAMPLE | 198.51.100.61 |
| r7pa03 | T+4:43 | CloudTrail eu-central-1 | GetCallerIdentity | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 10.50.10.31 |
| r7pa17 | T+4:53 | CloudTrail us-east-1 | GetRole ami-bake-instance | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 198.51.100.61 |
| r7pa23 | T+5:01 | CloudTrail eu-central-1 | CreateImage | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.50.10.27 |
| r7pa18 | T+5:12 | CloudTrail eu-central-1 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.50.10.27 |
| r7pa32 | T+5:24 | ServiceNow | change_request CHG0064109: Artifact sync user: key rotation and registry read access; window 2026-01-01 08:05:15 to 2026-01-02 06:22:36 |  | |
| r7pa19 | T+5:35 | CloudTrail us-east-1 | CreateAccessKey | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 |
| r7pa35 | T+5:45 | CloudTrail us-east-1 | AttachUserPolicy arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 |
| r7pa20 | T+5:57 | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.50.10.27 |
| r7pa33 | T+6:07 | CloudTrail eu-central-1 | ListSecrets | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.50.10.27 |
| r7pa34 | T+6:15 | CloudTrail eu-central-1 | GetSecretValue prod/platform/artifact-signing-key | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.50.10.27 |
| r7pa36 | T+6:35 | cisco_ftd | c.becker browsed to sts.eu-central-1.amazonaws.com | c.becker@globallogis.de WS-GL-DEV-03 | 10.50.10.3 to 198.51.100.90 |
| r7pa24 | T+6:37 | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.240 |
| r7pa04 | T+6:54 | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa05 | T+7:04 | CloudTrail us-east-1 | ListUsers (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa06 | T+7:15 | CloudTrail us-east-1 | ListRoles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa07 | T+7:25 | CloudTrail us-east-1 | ListInstanceProfiles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa21 | T+7:36 | CloudTrail us-east-1 | GetRole platform-admin-automation | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa22 | T+7:47 | CloudTrail us-east-1 | ListAttachedRolePolicies platform-admin-automation | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa09 | T+8:07 | CloudTrail eu-central-1 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa10 | T+8:19 | CloudTrail eu-central-1 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa08 | T+8:29 | GuardDuty eu-central-1 sev 2 | Discovery:IAMUser/AnomalousBehavior (ListInstanceProfiles) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 (OVH SAS, Paris, France) |
| r7pa25 | T+8:39 | CloudTrail us-east-1 | ListAttachedUserPolicies (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa26 | T+8:49 | CloudTrail eu-central-1 | GetCallerIdentity | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 10.50.10.44 |
| r7pa11 | T+9:00 | CloudTrail us-east-1 | AttachUserPolicy arn:aws:iam::aws:policy/AdministratorAccess | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 |
| r7pa27 | T+9:12 | CloudTrail us-east-1 | ListAttachedUserPolicies | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa13 | T+9:21 | CloudTrail eu-central-1 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa12 | T+9:30 | GuardDuty eu-central-1 sev 5 | PrivilegeEscalation:IAMUser/AnomalousBehavior (AttachUserPolicy) | AssumedRole platform-admin-automation ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 (AMAZON-02, Frankfurt am Main, Germany) |
| r7pa14 | T+9:41 | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 |
| r7pa28 | T+9:50 | GuardDuty eu-central-1 sev 5 | Persistence:IAMUser/AnomalousBehavior (CreateAccessKey) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.206 (OVH SAS, Paris, France) |
| r7pa15 | T+9:59 | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.211 |
| r7pa29 | T+10:10 | CloudTrail eu-central-1 | ListSecrets | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.211 |
| r7pa30 | T+10:21 | CloudTrail eu-central-1 | GetSecretValue prod/billing/ledger-db-admin | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.211 |
| r7pa31 | T+10:31 | CloudTrail eu-central-1 | GetSecretValue prod/platform/artifact-signing-key | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.211 |

TIMELINE quantumbank hard pinned: 183 feed rows, 37 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7pa00 | T+3:56 | ServiceNow | change_request CHG0064102: Weekly golden image bake, platform build; window 2026-01-01 07:53:56 to 2026-01-01 08:06:26 |  | |
| r7pa01 | T+4:06 | CloudTrail eu-central-2 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 |
| r7pa02 | T+4:16 | CloudTrail eu-central-2 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa16 | T+4:26 | CloudTrail us-east-1 | ListInstanceProfiles | AssumedRole assumed-role/iam-inventory-reader/nightly-inventory ASIAR5JN2VC8YEXAMPLE | 198.51.100.61 |
| r7pa03 | T+4:38 | CloudTrail eu-central-2 | GetCallerIdentity | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 10.100.1.31 |
| r7pa17 | T+4:50 | CloudTrail us-east-1 | GetRole ami-bake-instance | AssumedRole assumed-role/ami-bake-instance/i-04c9e2b7a1f63d80e ASIAK8DM3RW7PEXAMPLE | 198.51.100.61 |
| r7pa23 | T+5:01 | CloudTrail eu-central-2 | CreateImage | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 |
| r7pa18 | T+5:11 | CloudTrail eu-central-2 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 10.100.1.27 |
| r7pa32 | T+5:22 | ServiceNow | change_request CHG0064109: Artifact sync user: key rotation and registry read access; window 2026-01-01 08:05:14 to 2026-01-02 06:24:00 |  | |
| r7pa19 | T+5:34 | CloudTrail us-east-1 | CreateAccessKey | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 |
| r7pa35 | T+5:47 | CloudTrail us-east-1 | AttachUserPolicy arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly | AssumedRole assumed-role/platform-pipeline-apply/pipeline-7733 ASIAW4GT7PD2QEXAMPLE | 198.51.100.61 |
| r7pa20 | T+5:59 | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.100.1.27 |
| r7pa33 | T+6:10 | CloudTrail eu-central-2 | ListSecrets | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.100.1.27 |
| r7pa34 | T+6:22 | CloudTrail eu-central-2 | GetSecretValue prod/platform/artifact-signing-key | IAMUser user/svc-artifact-sync AKIAQ7MB4XN2SEXAMPLE | 10.100.1.27 |
| r7pa36 | T+6:32 | paloalto | l.brunner browsed to sts.eu-central-2.amazonaws.com | l.brunner@quantumbank.ch WKS-QB-020 | 10.100.1.20 to 198.51.100.90 |
| r7pa24 | T+6:33 | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 198.51.100.240 |
| r7pa04 | T+7:02 | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa05 | T+7:13 | CloudTrail us-east-1 | ListUsers (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa06 | T+7:23 | CloudTrail us-east-1 | ListRoles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa07 | T+7:32 | CloudTrail us-east-1 | ListInstanceProfiles | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa21 | T+7:43 | CloudTrail us-east-1 | GetRole platform-admin-automation | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa22 | T+7:55 | CloudTrail us-east-1 | ListAttachedRolePolicies platform-admin-automation | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa09 | T+8:17 | CloudTrail eu-central-2 | RunInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa10 | T+8:50 | CloudTrail eu-central-2 | AssumeRole | AWSService ec2.amazonaws.com | ec2.amazonaws.com |
| r7pa08 | T+9:01 | GuardDuty eu-central-2 sev 2 | Discovery:IAMUser/AnomalousBehavior (ListInstanceProfiles) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 (OVH SAS, Paris, France) |
| r7pa25 | T+9:24 | CloudTrail us-east-1 | ListAttachedUserPolicies (AccessDenied) | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa26 | T+9:34 | CloudTrail eu-central-2 | GetCallerIdentity | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 10.100.1.44 |
| r7pa11 | T+9:46 | CloudTrail us-east-1 | AttachUserPolicy arn:aws:iam::aws:policy/AdministratorAccess | AssumedRole assumed-role/platform-admin-automation/i-0a7d3f91c2e84b6d5 ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 |
| r7pa27 | T+9:57 | CloudTrail us-east-1 | ListAttachedUserPolicies | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa13 | T+10:08 | CloudTrail eu-central-2 | TerminateInstances | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa12 | T+10:19 | GuardDuty eu-central-2 sev 5 | PrivilegeEscalation:IAMUser/AnomalousBehavior (AttachUserPolicy) | AssumedRole platform-admin-automation ASIAT6QX9LB2NEXAMPLE | 198.51.100.61 (AMAZON-02, Zurich, Switzerland) |
| r7pa14 | T+10:30 | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 |
| r7pa28 | T+10:41 | GuardDuty eu-central-2 sev 5 | Persistence:IAMUser/AnomalousBehavior (CreateAccessKey) | IAMUser svc-ami-bake AKIAV3HN8QT6WEXAMPLE | 192.0.2.215 (OVH SAS, Paris, France) |
| r7pa15 | T+10:52 | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.152 |
| r7pa29 | T+11:12 | CloudTrail eu-central-2 | ListSecrets | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.152 |
| r7pa30 | T+11:33 | CloudTrail eu-central-2 | GetSecretValue prod/billing/ledger-db-admin | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.152 |
| r7pa31 | T+11:54 | CloudTrail eu-central-2 | GetSecretValue prod/platform/artifact-signing-key | IAMUser user/ops-breakglass AKIAE4WK7ZD9REXAMPLE | 192.0.2.152 |

SOLO cloud-aws-iam-privesc-policy-version on rocketstack

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7pv00 | 2026-11-24 13:10:00 | ServiceNow | change_request CHG0064087: Nightly ETL: read access to the curated orders bucket; window 2026-11-24 12:55:00 to 2026-11-24 14:10:00 |  | |
| r7pv01 | 2026-11-24 13:20:00 | CloudTrail us-east-1 | CreatePolicyVersion arn:aws:iam::677005474693:policy/etl-nightly-access | AssumedRole assumed-role/terraform-apply/pipeline-9140 ASIAH2PV6MK9DEXAMPLE | 172.16.10.15 |
| r7pv02 | 2026-11-26 13:20:00 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv03 | 2026-11-26 13:20:36 | CloudTrail us-east-1 | CreateUser (AccessDenied) | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv04 | 2026-11-26 13:21:12 | CloudTrail us-east-1 | ListAttachedUserPolicies | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv05 | 2026-11-26 13:21:36 | CloudTrail us-east-1 | GetPolicy arn:aws:iam::677005474693:policy/etl-nightly-access | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv06 | 2026-11-26 13:21:54 | CloudTrail us-east-1 | ListPolicyVersions arn:aws:iam::677005474693:policy/etl-nightly-access | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv07 | 2026-11-26 13:24:00 | CloudTrail us-east-1 | CreatePolicyVersion arn:aws:iam::677005474693:policy/etl-nightly-access | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv08 | 2026-11-26 13:25:30 | GuardDuty us-east-1 sev 5 | PrivilegeEscalation:IAMUser/AnomalousBehavior (CreatePolicyVersion) | IAMUser svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 (M247 EUROPE SRL, Amsterdam, Netherlands) |
| r7pv09 | 2026-11-26 13:27:00 | CloudTrail us-east-1 | CreateUser | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv10 | 2026-11-26 13:27:18 | CloudTrail us-east-1 | AttachUserPolicy arn:aws:iam::aws:policy/AdministratorAccess | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv11 | 2026-11-26 13:27:36 | CloudTrail us-east-1 | CreateAccessKey | IAMUser user/svc-etl-nightly AKIAN5RC8JW3TEXAMPLE | 192.0.2.214 |
| r7pv12 | 2026-11-26 14:15:00 | CloudTrail us-east-1 | ListBuckets | IAMUser user/svc-etl-archive AKIAZ9LT4QB6XEXAMPLE | 192.0.2.233 |
