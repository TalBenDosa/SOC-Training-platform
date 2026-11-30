# EC2 instance compromise: story brief

Family `cloud-aws-ec2-foothold`. Code: `src/app/(app)/dashboard/cloud-stories/round7-aws.ts`. Sources S1 ... are in `evidence.json`.

## 0. Plan for this use case

- **Coverage in the team pool before this change:** partly. `web-ssrf-cloud-metadata` reaches instance credentials through a web flaw, and `cloud-aws-iam-privesc-passrole-instance` launches a new instance. No team story takes over an existing workload instance through the cloud's own management channel.
- **Premise that differs:** nothing is exploited and nothing is launched. A runbook key that may run Systems Manager documents sends a shell document to a production web instance. The instance becomes the foothold: its own role, from its own address, does what the attacker wants.
- **Family id, complexity, companies:** `cloud-aws-ec2-foothold`; team variant **core**; rocketstack, globallogis, quantumbank.
- **Data sources:** CloudTrail, GuardDuty, ServiceNow. **VPC Flow Logs are not used**: the `aws_vpcflow` native module exists, but the platform has no authored flow telemetry (no emitter, no field registry entry for the vendor, the module renders accepted flows only). Building that is its own piece of work; the network side is carried by the GuardDuty finding, which comes from GuardDuty's own flow stream (S9). Stated again in section 3.
- **How the team reaches it:** demo AWS companies on medium. A named organisation only when its Environment includes AWS, on medium.

| Variant | Story id | Mode | Complexity |
|---|---|---|---|
| Team Training | `cloud-aws-ec2-foothold-run-command` | team | core |
| Single player twin | `cloud-aws-ec2-foothold-instance-connect` | solo | core |

## 1. Premise (team)

Operations keeps a user, `svc-ops-runbook`, whose key the runbook tool uses to run Systems Manager documents. The key
is used one night from an outside address: it lists the managed instances, sends the document `AWS-RunShellScript` to
the web-orders instance and fetches the result. Minutes later GuardDuty reports the instance querying an address that is on a
command and control threat list, and the instance's own role session lists the account's secrets and reads two of them.

## 2. Kill chain (team)

| # | Row | What the attacker does | ATT&CK | Data source | Operation | Actor | Source | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|---|
| 1 | r7ea02 | Checks the key | T1078.004 (Initial Access) | CloudTrail, STS | `GetCallerIdentity` | IAMUser `svc-ops-runbook`, `AKIAG6ZP3WL9TEXAMPLE` | 192.0.2.125 | The runbook key at a public address, AWS CLI |
| 2 | r7ea03 | Lists managed instances | T1580 (Discovery) | CloudTrail, `ssm.amazonaws.com` | `DescribeInstanceInformation` | same | same | Which instances Systems Manager can reach |
| 3 | r7ea04 | Runs a shell document on one instance | T1651 Cloud Administration Command (Execution) | CloudTrail, SSM | `SendCommand` | same | same | `documentName` `AWS-RunShellScript`, one instance id, `parameters` hidden, a `commandId` in the response |
| 4 | r7ea05 | Fetches the output | T1651 | CloudTrail, SSM | `GetCommandInvocation` | same | same | Same `commandId`, same instance: someone waited for the result |
| 5 | r7ea06 | (detection) | T1071.001 Application Layer Protocol: Web Protocols (Command and Control) | GuardDuty | `Backdoor:EC2/C&CActivity.B`, High | resource: that instance | remote 203.0.113.76, port 443 | The instance is talking to an address GuardDuty's threat intelligence lists |
| 6 | r7ea07 | The instance's role checks its identity | T1078.004 | CloudTrail, STS | `GetCallerIdentity` | AssumedRole `web-orders-instance/i-0b82e4d6a9c1f7350`, `ec2RoleDelivery` 2.0 | the instance's public address | The role is used with the AWS CLI; the application uses an SDK |
| 7 | r7ea08 | Lists secrets | T1555.006 (Credential Access) | CloudTrail, Secrets Manager | `ListSecrets` | same session | same | The web role enumerating every secret |
| 8-9 | r7ea09, r7ea10 | Reads two secrets | T1555.006 | CloudTrail, Secrets Manager | `GetSecretValue` (`secretId`) | same session | same | The orders database credentials, then a payments secret the web tier does not own |
| 10 | r7ea11 | (detection) | T1555.006 | GuardDuty | `CredentialAccess:IAMUser/AnomalousBehavior`, Medium, api `GetSecretValue` | key of the role session | the instance's public address | Names the session key of rows 6 to 9 |

Rows per data source (team, 13): CloudTrail 10 (8 attack, 2 look-alike), GuardDuty 2, ServiceNow 1.

Added 2026-11-30 (tell check, one operation one severity): r7ea12, a second look-alike. After the patch reboot the
orders service reads its own database secret, `prod/orders/db-credentials`, with the application's SDK (Boto3), from
the instance's address, under an earlier session key of the same role. It is the one `GetSecretValue` this role makes
in the ordinary way. The intruder's session reads the same secret with the AWS CLI, after listing every secret, and
then a payments secret the role never read. Both findings' addresses about the instance now name Amazon as the
network: the instance's public address is the company's own, in its Region.

## 3. What is deliberately not logged

| Step | Why there is no row | How the story stays investigable |
|---|---|---|
| What the shell document ran | CloudTrail records `SendCommand` with `parameters` `HIDDEN_DUE_TO_SECURITY_REASONS` (S1) | The document name, the target and what the instance did next |
| Processes, files and connections on the instance | No host telemetry from the instance in the story, and **no VPC Flow Log rows** (see section 0) | The connection is known only through the GuardDuty finding: instance, remote address, port |
| Use of the instance's credentials away from the instance | It does not happen: the session acts from the instance's own address | That is why there is no credential-exfiltration finding, and why the instance itself has to be contained |
| How the runbook key leaked | No AWS log records it | The first row is the key at a new address |

## 4. The benign look-alike (team)

The monthly patch window (CHG0064141, r7ea00): `SendCommand` `AWS-RunPatchBaseline` to the same web-orders instance
and a batch instance, by the patch automation role from inside the VPC (r7ea01). Same API, same instance, same request
and response shape (asserted), `parameters` hidden in both. What separates them: the document, the caller, the source
address, the change ticket, and what the instance does afterwards.

## 5. The pivots

| Pivot | Rows |
|---|---|
| Instance id `i-0b82e4d6a9c1f7350` | r7ea01, r7ea04, r7ea05, r7ea06 (finding), r7ea07 to r7ea10 (session name) |
| Command id | r7ea04 (response), r7ea05 (request) |
| Runbook key and attacker address | r7ea02 to r7ea05 |
| Instance role session key `ASIAY7CV4MR3HEXAMPLE` | r7ea07 to r7ea10, r7ea11 (finding) |
| Instance public address | r7ea07 to r7ea11 |

## 6. Roles in the team

- **Tier-1:** a High finding about an instance and a Medium finding about a role, that do not name each other. The trap is the patch window's `SendCommand` on the same instance.
- **Tier-2:** join them through the instance id: the shell document, the instance's outbound connection, the role session named after that instance reading secrets.
- **Tier-3:** scope: which secrets were read and what each unlocks, whether the session did anything else, and what the missing host and flow evidence leaves unknown.
- **SOC Manager:** approve isolating the web-orders instance, deactivating the runbook key and rotating the two secrets. Hard call: the instance serves production orders, the runbook key is what operations uses to respond to incidents, and rotating the payments secret needs the payments team.

## 7. The solo twin

`cloud-aws-ec2-foothold-instance-connect` (core): another path of the same class. A deploy agent's key is used from
outside: it lists instances, opens TCP 22 to `0.0.0.0/0` on a security group (`AuthorizeSecurityGroupIngress`) and
pushes its own SSH key to a report worker with EC2 Instance Connect (`SendSSHPublicKey`). The worker's role session
then lists buckets and secrets and reads one. Look-alike: a support engineer's own `SendSSHPublicKey` to the same
instance from the office. Rows (10): CloudTrail 9, GuardDuty 1. The SSH connection itself is not an API call and is not logged.
