/**
 * cloud-attacker-defense-evasion, signature exercise (room review wave 2):
 * "List Every Impairment and the Exact Revert".
 * From the CloudTrail export of the compromised role's two hours, the learner inventories every
 * call that blinded logging or detection, every exposure the attacker opened, and writes the
 * revert plan in order with the exact identifiers. Replaces cad-q1 and cad-q2 (CloudTrail
 * patterns described in prose), cad-o1 (chain order from the reading) and cad-m1 (action to
 * eventName matching).
 *
 * Fixture note: eventSource values (service.amazonaws.com) are left out because the missions
 * fixture test only allows Microsoft and a few other real domains.
 *
 * Engine note: the workstation version (the learner runs jq over the export) needs a machine
 * image registered in src/lib/missions/machines, a shared file. Until then the export is shown
 * as an artifact (READY fallback).
 *
 * Sources: AWS CloudTrail API Reference (StopLogging, PutEventSelectors, GetTrailStatus,
 * StartLogging); Amazon GuardDuty API (DeleteDetector, CreateDetector); Amazon EC2 API
 * (DeleteFlowLogs, AuthorizeSecurityGroupIngress, RevokeSecurityGroupIngress with
 * SecurityGroupRuleIds, ModifySnapshotAttribute createVolumePermission, RunInstances); AWS
 * Security Incident Response Guide; MITRE ATT&CK T1685.002 (Disable or Modify Cloud Log, ATT&CK v19 numbering as in this room),
 * T1686.001 (Cloud Firewall), T1578.002 (Create Cloud Instance), T1537 (Transfer Data to Cloud Account).
 */
import type { MissionTask } from "../types";

const ROLE = "arn:aws:sts::482915007733:assumed-role/ec2-webapp-role/i-0a1b2c3d4e5f67890";
const ip = "\"sourceIPAddress\":\"203.0.113.147\",\"userAgent\":\"aws-cli/2.13.0 Python/3.11.4 Linux/5.15.0\"";
const who = `"userIdentity":{"type":"AssumedRole","arn":"${ROLE}","accountId":"482915007733"}`;

const EXPORT = [
  "$ jq -c '.Records[] | select(.eventTime >= \"2026-08-04T02:30:00Z\" and .eventTime < \"2026-08-04T04:30:00Z\") | select(.readOnly == false)' cloudtrail-482915007733-20260804.json",
  `{"eventTime":"2026-08-04T02:31:08Z","eventName":"CreatePolicyVersion","awsRegion":"us-east-1",${ip},${who},"requestParameters":{"policyArn":"arn:aws:iam::482915007733:policy/webapp-runtime","setAsDefault":true},"readOnly":false}`,
  `{"eventTime":"2026-08-04T02:39:51Z","eventName":"StopLogging","awsRegion":"us-east-1",${ip},${who},"requestParameters":{"name":"arn:aws:cloudtrail:us-east-1:482915007733:trail/nexacorp-mgmt-trail"},"readOnly":false}`,
  `{"eventTime":"2026-08-04T02:41:12Z","eventName":"PutEventSelectors","awsRegion":"us-east-1",${ip},${who},"requestParameters":{"trailName":"nexacorp-data-trail","eventSelectors":[{"readWriteType":"WriteOnly","includeManagementEvents":false,"dataResources":[]}]},"readOnly":false}`,
  `{"eventTime":"2026-08-04T02:44:05Z","eventName":"DeleteDetector","awsRegion":"sa-east-1",${ip},${who},"requestParameters":{"detectorId":"6ec1b0a4f2d93e7c58a1d0f4b2c6e9a3"},"readOnly":false}`,
  `{"eventTime":"2026-08-04T02:47:33Z","eventName":"AuthorizeSecurityGroupIngress","awsRegion":"us-east-1",${ip},${who},"requestParameters":{"groupId":"sg-0f3a8b2c1d9e7f456","ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":3389,"toPort":3389,"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}},"responseElements":{"securityGroupRuleSet":{"items":[{"securityGroupRuleId":"sgr-0d4e5f6a7b8c9012d"}]}},"readOnly":false}`,
  `{"eventTime":"2026-08-04T02:52:40Z","eventName":"CreateDeployment","awsRegion":"us-east-1","sourceIPAddress":"AWS Internal","userAgent":"AWS Internal","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::482915007733:assumed-role/ci-deploy-role/codepipeline-webtier","accountId":"482915007733"},"requestParameters":{"applicationName":"webtier","deploymentGroupName":"prod"},"readOnly":false}`,
  `{"eventTime":"2026-08-04T03:05:17Z","eventName":"CreateSnapshot","awsRegion":"us-east-1",${ip},${who},"requestParameters":{"volumeId":"vol-04b9e1c7a2d58f3e6","description":"backup"},"responseElements":{"snapshotId":"snap-0e5a7c3b9d1f24680","volumeId":"vol-04b9e1c7a2d58f3e6"},"readOnly":false}`,
  `{"eventTime":"2026-08-04T03:09:40Z","eventName":"ModifySnapshotAttribute","awsRegion":"us-east-1",${ip},${who},"requestParameters":{"snapshotId":"snap-0e5a7c3b9d1f24680","createVolumePermission":{"add":{"items":[{"userId":"739104582266"}]}},"attributeType":"CREATE_VOLUME_PERMISSION"},"readOnly":false}`,
  `{"eventTime":"2026-08-04T03:15:02Z","eventName":"RunInstances","awsRegion":"us-east-1","sourceIPAddress":"AWS Internal","userAgent":"AWS Internal","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::482915007733:assumed-role/AWSServiceRoleForAutoScaling/AutoScaling","accountId":"482915007733"},"responseElements":{"instancesSet":{"items":[{"instanceId":"i-0c6d2a8e4b1f3a579"}]}},"readOnly":false}`,
  `{"eventTime":"2026-08-04T03:22:02Z","eventName":"RunInstances","awsRegion":"ap-southeast-3",${ip},${who},"requestParameters":{"instanceType":"c5.4xlarge","imageId":"ami-0f2b7d1e9c4a63b58"},"responseElements":{"instancesSet":{"items":[{"instanceId":"i-07c4e2a9b1d3f5068"}]}},"readOnly":false}`,
  `{"eventTime":"2026-08-04T03:51:26Z","eventName":"DeleteFlowLogs","awsRegion":"us-east-1",${ip},${who},"requestParameters":{"DeleteFlowLogsRequest":{"FlowLogId":{"content":"fl-0b7c2e94d51a3f608","tag":1}}},"responseElements":{"DeleteFlowLogsResponse":{"unsuccessful":""}},"readOnly":false}`,
].join("\n");

export const CAD_IMPAIRMENT_INVENTORY: MissionTask = {
  type: "mission",
  id: "cad-inv1",
  heading: "List Every Impairment and the Exact Revert",
  mentor: "Nils Ferreira-Okoye",
  story: "The security group change you just scoped was one call out of many. Nils exports every write call in NexaCorp's account between 02:30 and 04:30 UTC on 4 August. \"An attacker who opens a door also turns off the cameras. Before anyone starts reverting, I want the full list: what they blinded, what they opened, what they started, each with the exact ID. Reverting half of it is how they stay.\"",
  objective: "Inventory every logging, detection and exposure change the compromised role made, and write the revert plan in order with exact identifiers.",
  artifacts: [{ id: "cad-inv1-ct", title: "CloudTrail export, account 482915007733, write calls 02:30 to 04:30 UTC (one record per line)", format: "mono", body: EXPORT }],
  steps: [
    {
      kind: "fields", id: "blind", xp: 25,
      prompt: "1. Keep only the records whose userIdentity.arn is the compromised ec2-webapp-role session.\n2. Find every call that stopped or narrowed logging, or removed a detector, and read its target and region.",
      artifactIds: ["cad-inv1-ct"],
      fields: [
        { id: "stopped", label: "Trail that stopped logging (name)", format: "text", placeholder: "trail name", accept: ["nexacorp-mgmt-trail", "arn:aws:cloudtrail:us-east-1:482915007733:trail/nexacorp-mgmt-trail"], coach: "requestParameters.name on the StopLogging record; the trail name is the last part of the ARN." },
        { id: "narrowed", label: "Trail whose event selectors were narrowed (name)", format: "text", placeholder: "trail name", accept: ["nexacorp-data-trail"], coach: "The PutEventSelectors record: management events off and no data resources means that trail now records almost nothing." },
        { id: "gdregion", label: "Region where the threat detector was deleted", format: "text", placeholder: "region code", accept: ["sa-east-1"], coach: "awsRegion on the DeleteDetector record. GuardDuty is regional: the other regions still run." },
        { id: "flowlog", label: "Flow log that was deleted (ID)", format: "text", placeholder: "fl-...", accept: ["fl-0b7c2e94d51a3f608"], coach: "The last record of the window: FlowLogId inside DeleteFlowLogsRequest." },
      ],
      hint: "Four of the role's calls touched visibility: two on trails, one on a detector, one on network logs.",
      where: "eventName and requestParameters on the records whose arn ends in i-0a1b2c3d4e5f67890.",
      worked: "StopLogging on nexacorp-mgmt-trail (02:39:51); PutEventSelectors on nexacorp-data-trail, management events off and no data resources (02:41:12); DeleteDetector in sa-east-1 (02:44:05); DeleteFlowLogs fl-0b7c2e94d51a3f608 (03:51:26).",
      debrief: "Defense impairment in a cloud account is a handful of control-plane calls, each recorded by CloudTrail itself until the trail stops: the StopLogging record is the last thing that trail wrote. Note the regional scope: a deleted detector in one region leaves the others running, which is why the attacker chose the region it then used, or one it did not.",
    },
    {
      kind: "fields", id: "open", xp: 25,
      prompt: "1. From the same role's records, list what it opened or started: the data it shared out and the compute it launched.\n2. Ignore calls made by other identities, such as the deployment pipeline and Auto Scaling.",
      artifactIds: ["cad-inv1-ct"],
      fields: [
        { id: "acct", label: "Outside AWS account the snapshot was shared with", format: "text", placeholder: "12-digit account ID", accept: ["739104582266"], coach: "createVolumePermission add userId on ModifySnapshotAttribute." },
        { id: "snap", label: "Snapshot that was shared", format: "text", placeholder: "snap-...", accept: ["snap-0e5a7c3b9d1f24680"], coach: "The snapshotId created at 03:05 and shared at 03:09." },
        { id: "inst", label: "Instance the attacker launched", format: "text", placeholder: "i-...", accept: ["i-07c4e2a9b1d3f5068"], coach: "RunInstances by the compromised role, not by Auto Scaling.", traps: [{ value: "i-0c6d2a8e4b1f3a579", say: "That instance was launched by the Auto Scaling service-linked role in us-east-1, the web tier scaling out." }] },
        { id: "instregion", label: "Region of that instance", format: "text", placeholder: "region code", accept: ["ap-southeast-3"], coach: "awsRegion on the same record." },
      ],
      hint: "Two RunInstances records: check who made each one.",
      where: "ModifySnapshotAttribute, CreateSnapshot and RunInstances records, filtered on userIdentity.arn.",
      worked: "snap-0e5a7c3b9d1f24680 (from vol-04b9e1c7a2d58f3e6) shared with account 739104582266; i-07c4e2a9b1d3f5068, a c5.4xlarge in ap-southeast-3. The us-east-1 RunInstances is Auto Scaling and the CreateDeployment is the pipeline.",
      debrief: "Separate the attacker's calls from the account's normal automation by identity first, then by region and pattern. A snapshot shared to an outside account is data that can be copied out at any time until the permission is removed; an instance in a region nobody uses is compute nobody is watching.",
    },
    {
      kind: "report", id: "revert", xp: 35,
      prompt: "Write the revert plan in the order you would run it. Use the exact identifiers.\n1. Contain: stop the identity from making more changes.\n2. Restore visibility: every logging and detection change, undone.\n3. Close exposure: every door, share and machine.\n4. Verify: how you prove each is back.",
      slots: [
        {
          id: "contain", label: "1. Contain the identity", maxWords: 45, placeholder: "What you do to the role first",
          checks: [
            { label: "Acts on the ec2-webapp-role sessions or credentials", anyOf: ["revoke", "deny", "session", "AWSRevokeOlderSessions", "credentials", "disable"] },
            { label: "Removes the attacker's policy version", anyOf: ["policy version", "CreatePolicyVersion", "webapp-runtime", "previous version", "default version", "SetDefaultPolicyVersion"] },
          ],
        },
        {
          id: "visibility", label: "2. Restore visibility", maxWords: 60, placeholder: "Trails, detector, flow logs",
          checks: [
            { label: "Restarts the stopped trail", anyOf: ["StartLogging", "start logging", "restart logging", "re-enable", "resume logging"] },
            { label: "Restores the event selectors", anyOf: ["PutEventSelectors", "event selector", "selectors", "nexacorp-data-trail"] },
            { label: "Recreates the GuardDuty detector in sa-east-1", anyOf: ["CreateDetector", "detector", "guardduty"] },
            { label: "Recreates the flow log", anyOf: ["flow log", "CreateFlowLogs", "flowlog"] },
          ],
        },
        {
          id: "exposure", label: "3. Close exposure", maxWords: 60, placeholder: "Rule, share, instance",
          checks: [
            { label: "Revokes the exact security group rule", anyOf: ["sgr-0d4e5f6a7b8c9012d"] },
            { label: "Removes the snapshot share for the outside account", anyOf: ["739104582266", "createVolumePermission", "snap-0e5a7c3b9d1f24680"] },
            { label: "Deals with the attacker's instance", anyOf: ["i-07c4e2a9b1d3f5068"] },
          ],
          forbidden: [
            { pattern: "re:delete\\w*\\s+(the\\s+)?(security\\s+group|sg-0f3a8b2c1d9e7f456)", say: "Deleting the whole security group breaks the production database's legitimate rules. Revoke only the rule the attacker added." },
            { pattern: "i-0c6d2a8e4b1f3a579", say: "That instance belongs to the web tier's Auto Scaling group. Leave it alone." },
          ],
        },
        {
          id: "verify", label: "4. Verify", maxWords: 45, placeholder: "How you prove it",
          checks: [
            { label: "Checks the trail is logging again", anyOf: ["GetTrailStatus", "IsLogging", "trail status", "logging is on", "logging again"] },
            { label: "Checks at least one more item", anyOf: ["ListDetectors", "DescribeFlowLogs", "DescribeSnapshotAttribute", "DescribeSecurityGroupRules", "DescribeInstances", "describe", "list"] },
          ],
        },
      ],
      solution: {
        slots: {
          contain: "Revoke all active sessions of ec2-webapp-role (deny tokens issued before now) and set the previous default version of webapp-runtime, deleting the attacker's policy version from 02:31.",
          visibility: "StartLogging on nexacorp-mgmt-trail; PutEventSelectors on nexacorp-data-trail back to the approved selectors; CreateDetector for GuardDuty in sa-east-1; CreateFlowLogs to replace fl-0b7c2e94d51a3f608.",
          exposure: "RevokeSecurityGroupIngress for sgr-0d4e5f6a7b8c9012d only; ModifySnapshotAttribute remove createVolumePermission for 739104582266 on snap-0e5a7c3b9d1f24680; snapshot then stop i-07c4e2a9b1d3f5068 in ap-southeast-3.",
          verify: "GetTrailStatus shows IsLogging true; ListDetectors in sa-east-1; DescribeSnapshotAttribute shows no outside account; DescribeSecurityGroupRules shows no 0.0.0.0/0 on 3389.",
        },
      },
      hint: "Contain first: a role that still holds its sessions can undo every revert you make.",
      where: "Your answers to the two previous steps, plus the security group rule ID and the policy version call from the export.",
      worked: "1. Revoke ec2-webapp-role's active sessions and restore the previous default version of webapp-runtime.\n2. StartLogging nexacorp-mgmt-trail; restore nexacorp-data-trail's event selectors; CreateDetector in sa-east-1; recreate the VPC flow log that fl-0b7c2e94d51a3f608 was.\n3. Revoke sgr-0d4e5f6a7b8c9012d only; remove createVolumePermission for 739104582266 from snap-0e5a7c3b9d1f24680 (and check whether the outside account already copied it); snapshot i-07c4e2a9b1d3f5068 for forensics, then stop or terminate it in ap-southeast-3.\n4. GetTrailStatus IsLogging true; ListDetectors in sa-east-1; DescribeFlowLogs; DescribeSnapshotAttribute; DescribeSecurityGroupRules.",
      debrief: "A revert plan runs in order: take the pen away from the attacker, turn the cameras back on so you can see the rest, then close each door precisely, then prove it. Precision matters both ways: revoking only sgr-0d4e5f6a7b8c9012d keeps the database's legitimate rules, and leaving the Auto Scaling instance alone keeps the website up.",
    },
  ],
};
