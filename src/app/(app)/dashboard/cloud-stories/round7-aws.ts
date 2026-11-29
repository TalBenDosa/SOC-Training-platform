/**
 * Cloud round 7, AWS: in-account IAM privilege escalation by a low-privilege principal. One family, a
 * single-player variant and a Team Training variant that share the technique and nothing else (no person, no
 * address, no resource). Authored on the NexaCorp identity and moved onto the first AWS shop (authoredFor);
 * instantiateStory re-homes people, account ids and domains per session.
 *
 *  family cloud-aws-iam-privesc
 *    team  a build user's long-term key launches an EC2 instance with an administrative instance profile
 *          (iam:PassRole is a permission, never a CloudTrail event: the launch record's response is where the passed
 *          profile shows), EC2 assumes the role for the instance, and the instance's role session attaches
 *          AdministratorAccess to the user that launched it.
 *    solo  a data job's long-term key publishes a new default version of the customer managed policy attached to
 *          itself (CreatePolicyVersion with setAsDefault), then creates an administrator of its own.
 *
 * Effects only: CloudTrail records, GuardDuty findings and change tickets. No user data, no policy tooling, no
 * commands. Access keys follow the documentation form (ending EXAMPLE). Research and the evidence ledger:
 * docs/team-stories/round7/cloud-aws-iam-privesc/.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { cloudTrailEvent, guardDutyFinding, type CloudTrailOpts } from "@/lib/sim/emitters/cloudtrail";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, authoredFor, benign, ticket, withIncident } from "../ai-stories/wave4-shared";

const ACCT = "418772153604";
const AWS_SHOPS = ["rocketstack", "globallogis", "quantumbank"];
const CLI = (command: string) => `aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#${command}`;
/** The AWS CLI on an EC2 instance (Ubuntu image, AWS kernel). */
const CLI_EC2 = (command: string) => `aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#${command}`;
const BOTO = "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44";
const TERRAFORM = "APN/1.0 HashiCorp/1.0 Terraform/1.9.6 (+https://www.terraform.io) terraform-provider-aws/5.73.0 (+https://registry.terraform.io/providers/hashicorp/aws) m/C aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/iam#1.37.2";
const ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess";
/** The finding types' one-line statements, as the GuardDuty IAM finding types page words them. */
const GD_DISCOVERY = "An API commonly used to discover resources was invoked in an anomalous way.";
const GD_PRIVESC = "An API commonly used to obtain high-level permissions to an AWS environment was invoked in an anomalous way.";
const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();

type Extra = Record<string, string | number | boolean>;
type Ct = Omit<CloudTrailOpts, "companyId">;
/**
 * The emitters stamp us-east-1 on every row. These stories name no region, so each company's records carry its own
 * home region (EC2 and STS are regional; IAM is recorded in us-east-1 whatever the company).
 */
function homeRegion(e: TelemetryEvent): TelemetryEvent {
  const { "aws.cloudtrail.awsRegion": _r, "cloud.region": _c, ...raw } = e.raw ?? {};
  return { ...e, raw };
}
const ct = (o: Ct): TelemetryEvent => homeRegion(cloudTrailEvent({ companyId: CX, accountId: ACCT, ...o }));
function gd(o: Omit<Parameters<typeof guardDutyFinding>[0], "companyId" | "accountId">): TelemetryEvent {
  return { ...homeRegion(guardDutyFinding({ companyId: CX, accountId: ACCT, ...o })), edr_scope: "non_edr" as const };
}
const req = (o: Extra): Extra => Object.fromEntries(Object.entries(o).map(([k, v]) => [`aws.cloudtrail.requestParameters.${k}`, v]));
/** responseElements the API returned: an id or a key minted here is the one the later rows carry (the analyst's pivot). */
const resp = (o: Extra): Extra => Object.fromEntries(Object.entries(o).map(([k, v]) => [`aws.cloudtrail.responseElements.${k}`, v]));
const iamUser = (name: string, key: string) => ({ actorType: "IAMUser" as const, actorName: name, arn: `arn:aws:iam::${ACCT}:user/${name}`, accessKeyId: key });
/** A role session. `since` is when the credentials were issued: the time of the AssumeRole row that minted them, when the story shows it. */
const roleSession = (role: string, session: string, key: string, since?: string) => ({
  actorType: "AssumedRole" as const, actorName: role, sessionIssuerName: role, arn: `arn:aws:sts::${ACCT}:assumed-role/${role}/${session}`, accessKeyId: key,
  ...(since ? { extra: { "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate": since } } : {}),
});

interface Launch { instanceId: string; imageId: string; instanceType: string; subnetId: string; vpcId: string; profile: string }
/**
 * RunInstances as CloudTrail records it. The request names the image, the type and the subnet; the instance id
 * and the instance profile the instance came up with are in responseElements.instancesSet.items[].
 */
const launchParams = (l: Launch): Extra => ({
  ...req({ "instancesSet.items.0.imageId": l.imageId, "instancesSet.items.0.minCount": 1, "instancesSet.items.0.maxCount": 1, instanceType: l.instanceType, subnetId: l.subnetId, "monitoring.enabled": false, disableApiTermination: false }),
  ...resp({
    "instancesSet.items.0.instanceId": l.instanceId, "instancesSet.items.0.imageId": l.imageId, "instancesSet.items.0.instanceType": l.instanceType,
    "instancesSet.items.0.instanceState.code": 0, "instancesSet.items.0.instanceState.name": "pending",
    "instancesSet.items.0.iamInstanceProfile.arn": `arn:aws:iam::${ACCT}:instance-profile/${l.profile}`,
    "instancesSet.items.0.subnetId": l.subnetId, "instancesSet.items.0.vpcId": l.vpcId,
    "instancesSet.items.0.monitoring.state": "disabled", "instancesSet.items.0.placement.tenancy": "default",
  }),
});
/**
 * The AssumeRole that the EC2 service makes for an instance profile: userIdentity AWSService invoked by
 * ec2.amazonaws.com, the instance id as the session name, the session's temporary key in the response. The caller
 * is the service, so the record carries its name where a caller's address would be.
 */
function ec2AssumesRole(o: { id: string; ts: string; role: string; instanceId: string; key: string; severity: TelemetryEvent["severity"]; mitre?: string; tactic?: string; description: string }): TelemetryEvent {
  const e = ct({
    id: o.id, ts: o.ts, eventName: "AssumeRole", eventSource: "sts.amazonaws.com", srcIp: "ec2.amazonaws.com", actorType: "AWSService", actorName: "", userAgent: "ec2.amazonaws.com",
    severity: o.severity, mitre: o.mitre, tactic: o.tactic, description: o.description,
    extra: { "aws.cloudtrail.userIdentity.invokedBy": "ec2.amazonaws.com", ...req({ roleArn: `arn:aws:iam::${ACCT}:role/${o.role}`, roleSessionName: o.instanceId }), ...resp({ "credentials.accessKeyId": o.key }) },
  });
  const { src_ip: _ip, geo: _geo, ...row } = e;
  const { "source.ip": _src, ...raw } = e.raw ?? {};
  return { ...row, raw };
}

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-iam-privesc, team: a build key passes an administrative role to an instance it launches
// ══════════════════════════════════════════════════════════════════════════════
function passRoleInstanceTeam(): TelemetryEvent[] {
  const T = at("2026-11-27T02:40:00Z");
  const atk = "192.0.2.118", reuse = "192.0.2.119";
  const runner = "10.20.4.27", bakeInstanceIp = "10.20.9.31";
  const builder = iamUser("svc-ami-bake", "AKIAV3HN8QT6WEXAMPLE");
  const bakeRole = "ami-bake-instance", adminRole = "platform-admin-automation";
  const bake: Launch = { instanceId: "i-04c9e2b7a1f63d80e", imageId: "ami-0e91b5d7c3a2f4068", instanceType: "t3.medium", subnetId: "subnet-0b61d4e8a27c935f1", vpcId: "vpc-07a2c4e19b63d8f05", profile: bakeRole };
  const odd: Launch = { instanceId: "i-0a7d3f91c2e84b6d5", imageId: "ami-0c3f6a1d92b47e850", instanceType: "t3.micro", subnetId: bake.subnetId, vpcId: bake.vpcId, profile: adminRole };
  const bakeSession = roleSession(bakeRole, bake.instanceId, "ASIAK8DM3RW7PEXAMPLE", T(-1559.6));
  const adminSession = roleSession(adminRole, odd.instanceId, "ASIAT6QX9LB2NEXAMPLE", T(6.4));
  const instancePublicIp = "198.51.100.61";
  const glass = "ops-breakglass", glassKey = "AKIAE4WK7ZD9REXAMPLE";
  const a = { ...builder, srcIp: atk };
  return withIncident([
    // The look-alike: the weekly image bake. The same user, the same key, the same API, and EC2 assuming a role for the new instance.
    ticket({ id: "r7pa00", ts: T(-1570), table: "change_request", number: "CHG0064102", state: "Implement", caller: "j.chen@nexacorp.com", severity: "informational",
      shortDescription: "Weekly golden image bake: pipeline user svc-ami-bake launches one builder instance with the ami-bake-instance profile", eventType: "policy_modification",
      description: "ServiceNow change CHG0064102 (Implement): the weekly golden image bake, run by svc-ami-bake from the build runner with the ami-bake-instance profile." }),
    benign(ct({
      ...builder, id: "r7pa01", ts: T(-1560), eventName: "RunInstances", eventSource: "ec2.amazonaws.com", srcIp: runner, userAgent: BOTO, severity: "low", extra: launchParams(bake),
      description: `CloudTrail RunInstances by svc-ami-bake from the build runner ${runner}, Boto3: one ${bake.instanceType}, instance ${bake.instanceId}, instance profile ${bakeRole}.`,
    }), "The weekly image bake (CHG0064102): launched from the build runner inside the VPC with the pipeline's SDK, and the instance came up with ami-bake-instance, the profile made for the bake."),
    benign(ec2AssumesRole({
      id: "r7pa02", ts: T(-1559.6), role: bakeRole, instanceId: bake.instanceId, key: bakeSession.accessKeyId, severity: "informational",
      description: `CloudTrail AssumeRole by the EC2 service for instance ${bake.instanceId}: role ${bakeRole}, session named after the instance.`,
    }), "EC2 fetching the bake instance's role credentials at boot. Every instance with a profile produces this record; the role is the bake's own."),
    benign(ct({
      ...bakeSession, id: "r7pa03", ts: T(-1557), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", srcIp: bakeInstanceIp, userAgent: CLI_EC2("sts.get-caller-identity"), readOnly: true, severity: "informational",
      description: `CloudTrail GetCallerIdentity by the ${bakeRole} session of instance ${bake.instanceId} from ${bakeInstanceIp}, a private address of the build subnet.`,
    }), "The bake script's first step on the builder instance, from a private address of the build subnet through the VPC endpoint."),

    ct({ ...a, id: "r7pa04", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the svc-ami-bake access key from ${atk}, AWS CLI.` }),
    ct({ ...a, id: "r7pa05", ts: T(0.4), eventName: "ListUsers", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-users"), readOnly: true, outcome: "failure", errorCode: "AccessDenied", severity: "low", mitre: "T1087.004", tactic: "Discovery",
      description: `CloudTrail ListUsers by svc-ami-bake from ${atk}, AccessDenied.` }),
    ct({ ...a, id: "r7pa06", ts: T(0.9), eventName: "ListRoles", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-roles"), readOnly: true, severity: "medium", mitre: "T1087.004", tactic: "Discovery",
      description: `CloudTrail ListRoles by svc-ami-bake from ${atk}.` }),
    ct({ ...a, id: "r7pa07", ts: T(1.3), eventName: "ListInstanceProfiles", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-instance-profiles"), readOnly: true, severity: "medium", mitre: "T1087.004", tactic: "Discovery",
      description: `CloudTrail ListInstanceProfiles by svc-ami-bake from ${atk}.` }),
    gd({
      id: "r7pa08", ts: T(2.5), findingType: "Discovery:IAMUser/AnomalousBehavior", gdSeverity: 2, title: GD_DISCOVERY,
      srcIp: atk, api: "ListInstanceProfiles", serviceName: "iam.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "IAMUser", userName: builder.actorName, accessKeyId: builder.accessKeyId,
      severity: "low", mitre: "T1087.004", tactic: "Discovery",
      description: `GuardDuty Discovery:IAMUser/AnomalousBehavior for IAM user svc-ami-bake, API ListInstanceProfiles from ${atk}.`,
    }),
    ct({ ...a, id: "r7pa09", ts: T(6), eventName: "RunInstances", eventSource: "ec2.amazonaws.com", userAgent: CLI("ec2.run-instances"), severity: "medium", mitre: "T1548.005", tactic: "Privilege Escalation", extra: launchParams(odd),
      description: `CloudTrail RunInstances by svc-ami-bake from ${atk}, AWS CLI: one ${odd.instanceType}, instance ${odd.instanceId}, instance profile ${adminRole}.` }),
    ec2AssumesRole({
      id: "r7pa10", ts: T(6.4), role: adminRole, instanceId: odd.instanceId, key: adminSession.accessKeyId, severity: "low", mitre: "T1548.005", tactic: "Privilege Escalation",
      description: `CloudTrail AssumeRole by the EC2 service for instance ${odd.instanceId}: role ${adminRole}, session named after the instance.`,
    }),
    ct({ ...adminSession, id: "r7pa11", ts: T(9), eventName: "AttachUserPolicy", eventSource: "iam.amazonaws.com", srcIp: instancePublicIp, userAgent: CLI_EC2("iam.attach-user-policy"), severity: "high", mitre: "T1098.003", tactic: "Privilege Escalation",
      extra: { ...adminSession.extra, ...req({ userName: builder.actorName, policyArn: ADMIN_POLICY }) },
      description: `CloudTrail AttachUserPolicy AdministratorAccess to svc-ami-bake by the ${adminRole} session of instance ${odd.instanceId} from ${instancePublicIp}.` }),
    gd({
      id: "r7pa12", ts: T(11), findingType: "PrivilegeEscalation:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_PRIVESC,
      srcIp: instancePublicIp, api: "AttachUserPolicy", serviceName: "iam.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "AssumedRole", userName: adminRole, accessKeyId: adminSession.accessKeyId,
      severity: "medium", mitre: "T1098.003", tactic: "Privilege Escalation",
      description: `GuardDuty PrivilegeEscalation:IAMUser/AnomalousBehavior for role ${adminRole}, API AttachUserPolicy from ${instancePublicIp}.`,
    }),
    ct({ ...a, id: "r7pa13", ts: T(12), eventName: "TerminateInstances", eventSource: "ec2.amazonaws.com", userAgent: CLI("ec2.terminate-instances"), severity: "medium", mitre: "T1578.003", tactic: "Defense Impairment",
      extra: { ...req({ "instancesSet.items.0.instanceId": odd.instanceId }), ...resp({ "instancesSet.items.0.instanceId": odd.instanceId, "instancesSet.items.0.currentState.code": 32, "instancesSet.items.0.currentState.name": "shutting-down", "instancesSet.items.0.previousState.code": 16, "instancesSet.items.0.previousState.name": "running" }) },
      description: `CloudTrail TerminateInstances ${odd.instanceId} by svc-ami-bake from ${atk}.` }),
    ct({ ...a, id: "r7pa14", ts: T(14), eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.create-access-key"), severity: "high", mitre: "T1098.001", tactic: "Persistence",
      extra: { ...req({ userName: glass }), ...resp({ "accessKey.accessKeyId": glassKey }) },
      description: `CloudTrail CreateAccessKey for ${glass} by svc-ami-bake from ${atk}.` }),
    ct({ ...iamUser(glass, glassKey), id: "r7pa15", ts: T(31), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", srcIp: reuse, userAgent: BOTO, readOnly: true, severity: "high", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by ${glass} with the new access key from ${reuse}, Boto3.` }),
  ], "inc:r7:aws-iam-privesc-team");
}

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-iam-privesc, solo: a data job's key publishes a new default version of its own policy
// ══════════════════════════════════════════════════════════════════════════════
function policyVersionSolo(): TelemetryEvent[] {
  const T = at("2026-11-26T13:20:00Z");
  const atk = "192.0.2.120", reuse = "192.0.2.121";
  const etl = iamUser("svc-etl-nightly", "AKIAN5RC8JW3TEXAMPLE");
  const policyArn = `arn:aws:iam::${ACCT}:policy/etl-nightly-access`;
  const pipeline = roleSession("terraform-apply", "pipeline-9140", "ASIAH2PV6MK9DEXAMPLE");
  const fresh = "svc-etl-archive", freshKey = "AKIAZ9LT4QB6XEXAMPLE";
  const a = { ...etl, srcIp: atk, userAgent: BOTO };
  const scoped = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::nexacorp-curated-orders","arn:aws:s3:::nexacorp-curated-orders/*"]},{"Effect":"Allow","Action":["iam:GetPolicy","iam:GetPolicyVersion","iam:ListPolicyVersions","iam:CreatePolicyVersion"],"Resource":"${policyArn}"}]}`;
  const everything = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`;
  return withIncident([
    ticket({ id: "r7pv00", ts: T(-2890), table: "change_request", number: "CHG0064087", state: "Closed Complete", caller: "t.harris@nexacorp.com", severity: "informational",
      shortDescription: "etl-nightly-access: add read on the curated orders bucket (Terraform, new default policy version)", eventType: "policy_modification",
      description: "ServiceNow change CHG0064087 (Closed Complete): the etl-nightly-access policy gains read on the curated orders bucket, applied by the Terraform pipeline." }),
    benign(ct({
      ...pipeline, id: "r7pv01", ts: T(-2880), eventName: "CreatePolicyVersion", eventSource: "iam.amazonaws.com", srcIp: "10.20.4.12", userAgent: TERRAFORM, severity: "medium",
      extra: { ...req({ policyArn, policyDocument: scoped, setAsDefault: true }), ...resp({ "policyVersion.versionId": "v3", "policyVersion.isDefaultVersion": true }) },
      description: "CloudTrail CreatePolicyVersion on etl-nightly-access by the terraform-apply role from inside the VPC, set as default: version v3, read on the curated orders bucket.",
    }), "The approved policy change (CHG0064087): published by the Terraform pipeline role from inside the VPC, and the document adds two S3 read actions on one named bucket."),

    ct({ ...a, id: "r7pv02", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the svc-etl-nightly access key from ${atk}, Boto3.` }),
    ct({ ...a, id: "r7pv03", ts: T(0.6), eventName: "CreateUser", eventSource: "iam.amazonaws.com", outcome: "failure", errorCode: "AccessDenied", severity: "low", mitre: "T1136.003", tactic: "Persistence",
      extra: req({ userName: fresh }),
      description: `CloudTrail CreateUser ${fresh} by svc-etl-nightly from ${atk}, AccessDenied.` }),
    ct({ ...a, id: "r7pv04", ts: T(1.2), eventName: "ListAttachedUserPolicies", eventSource: "iam.amazonaws.com", readOnly: true, severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ userName: etl.actorName }),
      description: `CloudTrail ListAttachedUserPolicies for svc-etl-nightly, called by svc-etl-nightly itself from ${atk}.` }),
    ct({ ...a, id: "r7pv05", ts: T(1.6), eventName: "GetPolicy", eventSource: "iam.amazonaws.com", readOnly: true, severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ policyArn }),
      description: `CloudTrail GetPolicy etl-nightly-access by svc-etl-nightly from ${atk}.` }),
    ct({ ...a, id: "r7pv06", ts: T(1.9), eventName: "ListPolicyVersions", eventSource: "iam.amazonaws.com", readOnly: true, severity: "medium", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ policyArn }),
      description: `CloudTrail ListPolicyVersions etl-nightly-access by svc-etl-nightly from ${atk}.` }),
    ct({ ...a, id: "r7pv07", ts: T(4), eventName: "CreatePolicyVersion", eventSource: "iam.amazonaws.com", severity: "medium", mitre: "T1098.003", tactic: "Privilege Escalation",
      extra: { ...req({ policyArn, policyDocument: everything, setAsDefault: true }), ...resp({ "policyVersion.versionId": "v4", "policyVersion.isDefaultVersion": true }) },
      description: `CloudTrail CreatePolicyVersion on etl-nightly-access by svc-etl-nightly from ${atk}, set as default: version v4, Action * on Resource *.` }),
    gd({
      id: "r7pv08", ts: T(5.5), findingType: "PrivilegeEscalation:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_PRIVESC,
      srcIp: atk, api: "CreatePolicyVersion", serviceName: "iam.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "IAMUser", userName: etl.actorName, accessKeyId: etl.accessKeyId,
      severity: "medium", mitre: "T1098.003", tactic: "Privilege Escalation",
      description: `GuardDuty PrivilegeEscalation:IAMUser/AnomalousBehavior for IAM user svc-etl-nightly, API CreatePolicyVersion from ${atk}.`,
    }),
    ct({ ...a, id: "r7pv09", ts: T(7), eventName: "CreateUser", eventSource: "iam.amazonaws.com", severity: "high", mitre: "T1136.003", tactic: "Persistence",
      extra: req({ userName: fresh }),
      description: `CloudTrail CreateUser ${fresh} by svc-etl-nightly from ${atk}.` }),
    ct({ ...a, id: "r7pv10", ts: T(7.3), eventName: "AttachUserPolicy", eventSource: "iam.amazonaws.com", severity: "high", mitre: "T1098.003", tactic: "Persistence",
      extra: req({ userName: fresh, policyArn: ADMIN_POLICY }),
      description: `CloudTrail AttachUserPolicy AdministratorAccess to ${fresh} by svc-etl-nightly from ${atk}.` }),
    ct({ ...a, id: "r7pv11", ts: T(7.6), eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", severity: "high", mitre: "T1098.001", tactic: "Persistence",
      extra: { ...req({ userName: fresh }), ...resp({ "accessKey.accessKeyId": freshKey }) },
      description: `CloudTrail CreateAccessKey for ${fresh} by svc-etl-nightly from ${atk}.` }),
    ct({ ...iamUser(fresh, freshKey), id: "r7pv12", ts: T(55), eventName: "ListBuckets", eventSource: "s3.amazonaws.com", srcIp: reuse, userAgent: BOTO, readOnly: true, severity: "high", mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail ListBuckets by the new user ${fresh} from ${reuse}, Boto3.` }),
  ], "inc:r7:aws-iam-privesc-solo");
}

export const CLOUD_R7_AWS_STORIES: AiStoryDef[] = [
  { id: "cloud-aws-iam-privesc-policy-version", title: "Data Job Key Publishes a New Default Version of Its Own Policy, Then Creates an Administrator",
    complexity: "core", family: "cloud-aws-iam-privesc", mode: "solo", companies: AWS_SHOPS, events: authoredFor("rocketstack", policyVersionSolo()) },
  { id: "cloud-aws-iam-privesc-passrole-instance", title: "Build Key Launches an Instance with an Administrative Profile, Then the Instance Grants Its Launcher Admin",
    complexity: "advanced", family: "cloud-aws-iam-privesc", mode: "team", companies: AWS_SHOPS, events: authoredFor("rocketstack", passRoleInstanceTeam()) },
];
