/**
 * Cloud round 7, AWS: in-account IAM privilege escalation by a low-privilege principal. One family, a
 * single-player variant and a Team Training variant that share the technique and nothing else (no person, no
 * address, no resource). Authored on the NexaCorp identity and moved onto the first AWS shop (authoredFor);
 * instantiateStory re-homes people, account ids and domains per session.
 *
 *  family cloud-aws-iam-privesc
 *    team  a build user's long-term key launches an EC2 instance with an administrative instance profile
 *          (iam:PassRole is a permission, never a CloudTrail event: the launch record's request and response are
 *          where the passed profile shows), EC2 assumes the role for the instance, and the instance's role session
 *          attaches AdministratorAccess to the user that launched it, from the VPC's own NAT address. The user then
 *          makes a second key for the break-glass administrator, and that key lists the secrets and reads two.
 *          Look-alikes: the weekly bake under its change, and a pipeline run under another change that makes a key
 *          for a user, attaches a managed policy to it and reads a secret.
 *    solo  a data job's long-term key publishes a new default version of the customer managed policy attached to
 *          itself (CreatePolicyVersion with setAsDefault), then creates an administrator of its own.
 *
 *  family cloud-aws-s3-public-exposure
 *    team  an engineer removes Block Public Access from an exports bucket and puts a policy for principal * on it;
 *          outside addresses then list and read it with no credentials (S3 data events).
 *    solo  an upload job's key sets the canned ACL public-read on its bucket, which is then read from outside.
 *  family cloud-aws-trail-tamper
 *    team  a log shipper's key narrows the trail's event selectors (write-only, no data events), then stops the trail;
 *          what the key does next is seen by GuardDuty only.
 *    solo  an operations session reads the trail's settings from a new address, then deletes the trail.
 *  family cloud-aws-ec2-foothold
 *    team  a runbook key runs a shell document on a web instance through Systems Manager; the instance's own role
 *          then reads secrets it never read.
 *    solo  a deploy key opens TCP 22 to the world and pushes its own key with EC2 Instance Connect.
 *
 * Effects only: CloudTrail records, GuardDuty findings and change tickets. No user data, no policy tooling, no
 * commands. Access keys follow the documentation form (ending EXAMPLE). Research and the evidence ledger:
 * docs/team-stories/round7/cloud-aws-iam-privesc/.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { isNonHumanAccount } from "@/lib/sim/nonHuman";
import { cloudTrailEvent, guardDutyFinding, type CloudTrailOpts } from "@/lib/sim/emitters/cloudtrail";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, authoredFor, benign, placeOutsideCallers, ticket, web, withIncident } from "../ai-stories/wave4-shared";

const ACCT = "418772153604";
const AWS_SHOPS = ["rocketstack", "globallogis", "quantumbank"];
const CLI = (command: string) => `aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#${command}`;
/** The AWS CLI on an EC2 instance (Ubuntu image, AWS kernel). */
const CLI_EC2 = (command: string) => `aws-cli/2.18.17 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#${command}`;
/** The AWS CLI on an engineer's Mac (the form of a published CloudTrail record of CLI 2.17.60 on macOS). */
const CLI_MAC = (command: string) => `aws-cli/2.17.60 md/awscrt#0.21.2 ua/2.0 os/macos#23.6.0 md/arch#arm64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#${command}`;
/** Other hosts' SDK builds: the same library is not the same client. */
const BOTO_OTHER = "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131";
const BOTO_JOB = "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.1.109-118.189.amzn2023.x86_64 md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard Botocore/1.35.36";
const BOTO = "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44";
const TERRAFORM = "APN/1.0 HashiCorp/1.0 Terraform/1.9.6 (+https://www.terraform.io) terraform-provider-aws/5.73.0 (+https://registry.terraform.io/providers/hashicorp/aws) m/C aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/iam#1.37.2";
const ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess";
/** The finding types' one-line statements, as the GuardDuty IAM finding types page words them. */
const GD_DISCOVERY = "An API commonly used to discover resources was invoked in an anomalous way.";
const GD_PRIVESC = "An API commonly used to obtain high-level permissions to an AWS environment was invoked in an anomalous way.";
const GD_PERSISTENCE = "An API commonly used to maintain unauthorized access to an AWS environment was invoked in an anomalous way.";
const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();
/**
 * The bake's change plan, as its planner wrote it. It says nothing of the network: that the build VPC reaches IAM
 * from one public address is for the trainee to work out from the rows of the VPC's own workloads (QA 2026-11-30:
 * the plan used to name the NAT gateway's address, and the ticket that clears the bake then explained the grant too).
 */
const BAKE_PLAN = "Weekly rebuild of the golden machine image. The build runner starts one builder instance in the build subnet with the bake's own instance profile, the bake script hardens and updates it, the runner registers the image and removes the builder. Back-out: keep last week's image as the launch default.";
/** The key rotation's change plan. The change stays open until the old key is deactivated, two days after the new one is made. */
const ROTATION_PLAN = "Quarterly rotation of the access key of the artifact sync user svc-artifact-sync, and read access to the container registry for the same user. The platform pipeline creates the new access key and stores it in the pipeline's secret store, and attaches the AWS managed policy AmazonEC2ContainerRegistryReadOnly so the sync job can mirror base images. The sync job on the build runner switches to the new key on its next run. Verification after the pipeline run: one sync run on the build runner with the new key, which confirms the caller identity, lists the secrets and reads the artifact signing key prod/platform/artifact-signing-key to sign a test artifact. The old key is deactivated after two days of clean sync runs, which closes the change. Back-out: keep the old key active and detach the policy.";
const ECR_READ_POLICY = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly";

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
/**
 * The emitter leaves the row's user empty, and the companies' own CloudTrail rows are written with one
 * (ci-pipeline@..., svc-dataops@...): a row with only an address in the console fields was a story row (QA 2026-11-29).
 * An IAM user that is a workload carries its name there, as the companies' workload rows do. A role session carries
 * none, like the companies' own Terraform and pipeline-role rows; a person's session names the person (ctp).
 */
const ct = (o: Ct): TelemetryEvent => {
  // A CloudTrail record carries an address and no place: the emitter's console location (set for an address the
  // platform's map knows) would exist on those rows only (QA 2026-11-30).
  const { geo: _geo, ...e } = homeRegion(cloudTrailEvent({ companyId: CX, accountId: ACCT, ...o }));
  const workload = (o.actorType ?? "IAMUser") === "IAMUser" && !!o.actorName && isNonHumanAccount(o.actorName);
  return workload ? { ...e, user_email: `${o.actorName}@nexacorp.com` } : e;
};
function gd(o: Omit<Parameters<typeof guardDutyFinding>[0], "companyId" | "accountId">): TelemetryEvent {
  // The finding's place is in its own remoteIpDetails (placeOutsideCallers, or the module's map), never a console block.
  const { geo: _geo, ...e } = homeRegion(guardDutyFinding({ companyId: CX, accountId: ACCT, ...o }));
  return { ...e, edr_scope: "non_edr" as const };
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

interface Launch { instanceId: string; imageId: string; instanceType: string; subnetId: string; vpcId: string; groupId: string; profile: string }
/**
 * RunInstances as CloudTrail records it. The request names the image, the type, the subnet, the security group and
 * the instance profile the caller passed (iamInstanceProfile.arn); user data is recorded as the fixed text
 * <sensitiveDataRemoved>, never its content. The instance id and the profile the instance came up with are in
 * responseElements.instancesSet.items[]. The instance's private address is left out of the response: an address
 * inside a response is not moved into the company's subnets with the rest of the story.
 */
const launchParams = (l: Launch): Extra => ({
  ...req({
    "instancesSet.items.0.imageId": l.imageId, "instancesSet.items.0.minCount": 1, "instancesSet.items.0.maxCount": 1, "groupSet.items.0.groupId": l.groupId,
    userData: "<sensitiveDataRemoved>", instanceType: l.instanceType, subnetId: l.subnetId, "monitoring.enabled": false, disableApiTermination: false,
    "iamInstanceProfile.arn": `arn:aws:iam::${ACCT}:instance-profile/${l.profile}`,
  }),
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
  const runner = "10.20.4.27", bakeInstanceIp = "10.20.9.31", oddInstanceIp = "10.20.9.44";
  /**
   * The build VPC's NAT gateway: its one public address. IAM is a global service with no endpoint in this VPC, so
   * every IAM call a workload of the VPC makes arrives from this address. The inventory job, the pipeline (twice) and
   * the bake instance show it long before the instance launched with the administrative profile does. No row says
   * what the address is: an instance session that speaks from a private address of the subnet and, in its next call,
   * from this one is the evidence.
   */
  const vpcEgress = "198.51.100.61";
  const builder = iamUser("svc-ami-bake", "AKIAV3HN8QT6WEXAMPLE");
  const bakeRole = "ami-bake-instance", adminRole = "platform-admin-automation";
  const bake: Launch = { instanceId: "i-04c9e2b7a1f63d80e", imageId: "ami-0e91b5d7c3a2f4068", instanceType: "t3.medium", subnetId: "subnet-0b61d4e8a27c935f1", vpcId: "vpc-07a2c4e19b63d8f05", groupId: "sg-0d52a7c9e41b6f380", profile: bakeRole };
  const odd: Launch = { instanceId: "i-0a7d3f91c2e84b6d5", imageId: "ami-0c3f6a1d92b47e850", instanceType: "t3.micro", subnetId: bake.subnetId, vpcId: bake.vpcId, groupId: bake.groupId, profile: adminRole };
  const bakeSession = roleSession(bakeRole, bake.instanceId, "ASIAK8DM3RW7PEXAMPLE", T(-1559.6));
  const adminSession = roleSession(adminRole, odd.instanceId, "ASIAT6QX9LB2NEXAMPLE", T(6.4));
  const inventory = roleSession("iam-inventory-reader", "nightly-inventory", "ASIAR5JN2VC8YEXAMPLE");
  const pipeline = roleSession("platform-pipeline-apply", "pipeline-7733", "ASIAW4GT7PD2QEXAMPLE");
  const sync = "svc-artifact-sync", syncKey = "AKIAQ7MB4XN2SEXAMPLE";
  const glass = "ops-breakglass", glassKey = "AKIAE4WK7ZD9REXAMPLE";
  const newImage = "ami-0f4a7c2e91d53b680";
  const secrets = ["prod/billing/ledger-db-admin", "prod/platform/artifact-signing-key"];
  /** The platform engineer who plans both changes, at the desk the office firewall names. Re-homed to the company's IT seat. */
  const planner = "j.chen@nexacorp.com";
  const desk = { host: "WS-OPS-2214", ip: "10.10.20.14", user: planner };
  const a = { ...builder, srcIp: atk };
  const g = { ...iamUser(glass, glassKey), srcIp: reuse, userAgent: BOTO_OTHER };
  const ended = (l: Launch): Extra => ({ ...req({ "instancesSet.items.0.instanceId": l.instanceId }), ...resp({ "instancesSet.items.0.instanceId": l.instanceId, "instancesSet.items.0.currentState.code": 32, "instancesSet.items.0.currentState.name": "shutting-down", "instancesSet.items.0.previousState.code": 16, "instancesSet.items.0.previousState.name": "running" }) });
  return withIncident([
    // The look-alike: the weekly image bake. The same user, the same key, the same API, and EC2 assuming a role for the new instance.
    benign(ticket({ id: "r7pa00", ts: T(-1570), table: "change_request", number: "CHG0064102", state: "Implement", caller: planner, severity: "informational",
      shortDescription: "Weekly golden image bake, platform build", eventType: "policy_modification",
      plan: { group: "Platform Engineering", window: [-10, 111], openedMinAgo: 2880, body: BAKE_PLAN },
      description: "ServiceNow change CHG0064102 (Implement): the weekly golden image bake of the platform build." }), "The change request itself: raised and approved before the work it describes."),
    benign(ct({
      ...builder, id: "r7pa01", ts: T(-1560), eventName: "RunInstances", eventSource: "ec2.amazonaws.com", srcIp: runner, userAgent: BOTO, severity: "medium", extra: launchParams(bake),
      description: `CloudTrail RunInstances by svc-ami-bake from the build runner ${runner}, Boto3: one ${bake.instanceType}, instance ${bake.instanceId}, instance profile ${bakeRole}.`,
    }), "The weekly image bake: launched from the build runner inside the VPC with the pipeline's SDK, and the instance came up with ami-bake-instance, the profile made for the bake."),
    benign(ec2AssumesRole({
      id: "r7pa02", ts: T(-1559.6), role: bakeRole, instanceId: bake.instanceId, key: bakeSession.accessKeyId, severity: "low",
      description: `CloudTrail AssumeRole by the EC2 service for instance ${bake.instanceId}: role ${bakeRole}, session named after the instance.`,
    }), "EC2 fetching the bake instance's role credentials at boot. Every instance with a profile produces this record; the role is the bake's own."),
    // The nightly inventory runs while the builder boots: a listing of instance profiles by a read-only role, through the NAT address.
    benign(ct({
      ...inventory, id: "r7pa16", ts: T(-1558.6), eventName: "ListInstanceProfiles", eventSource: "iam.amazonaws.com", srcIp: vpcEgress, userAgent: BOTO_JOB, readOnly: true, severity: "medium",
      description: `CloudTrail ListInstanceProfiles by the iam-inventory-reader role, session nightly-inventory, Boto3, from ${vpcEgress}.`,
    }), "The nightly IAM inventory: a read-only role's job, from inside the VPC, on its usual schedule."),
    benign(ct({
      ...bakeSession, id: "r7pa03", ts: T(-1556), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", srcIp: bakeInstanceIp, userAgent: CLI_EC2("sts.get-caller-identity"), readOnly: true, severity: "low",
      description: `CloudTrail GetCallerIdentity by the ${bakeRole} session of instance ${bake.instanceId} from ${bakeInstanceIp}, a private address of the build subnet.`,
    }), "The bake script's first step on the builder instance, from a private address of the build subnet through the VPC endpoint."),
    benign(ct({
      ...bakeSession, id: "r7pa17", ts: T(-1555.5), eventName: "GetRole", eventSource: "iam.amazonaws.com", srcIp: vpcEgress, userAgent: CLI_EC2("iam.get-role"), readOnly: true, severity: "low",
      extra: { ...bakeSession.extra, ...req({ roleName: bakeRole }) },
      description: `CloudTrail GetRole ${bakeRole} by the ${bakeRole} session of instance ${bake.instanceId} from ${vpcEgress}.`,
    }), "The bake script reading its own role. An IAM call from an instance of the build subnet leaves through the VPC's NAT gateway, so it shows the NAT address."),
    // The image the change is about. CreateImage takes the instance and a name and returns the new image's id.
    benign(ct({
      ...builder, id: "r7pa23", ts: T(-1541), eventName: "CreateImage", eventSource: "ec2.amazonaws.com", srcIp: runner, userAgent: BOTO, severity: "medium",
      extra: { ...req({ instanceId: bake.instanceId, name: "golden-base-w48" }), ...resp({ imageId: newImage }) },
      description: `CloudTrail CreateImage golden-base-w48 from instance ${bake.instanceId} by svc-ami-bake from the build runner ${runner}, Boto3: image ${newImage}.`,
    }), "The bake registering its image from the builder instance: the step the change exists for, from the build runner."),
    benign(ct({
      ...builder, id: "r7pa18", ts: T(-1529), eventName: "TerminateInstances", eventSource: "ec2.amazonaws.com", srcIp: runner, userAgent: BOTO, severity: "medium", extra: ended(bake),
      description: `CloudTrail TerminateInstances ${bake.instanceId} by svc-ami-bake from the build runner ${runner}, Boto3.`,
    }), "The end of the weekly bake: the build runner terminates the builder instance once the image is registered, as the change says."),

    // The second approved change of the day: a pipeline run rotates a user's key and gives the user a managed policy. Its
    // window stays open until the old key is deactivated two days later, so it is still open during the intrusion.
    benign(ticket({ id: "r7pa32", ts: T(-1515), table: "change_request", number: "CHG0064109", state: "Implement", caller: planner, severity: "informational",
      shortDescription: "Artifact sync user: key rotation and registry read access", eventType: "policy_modification",
      plan: { group: "Platform Engineering", type: "normal", window: [-10, 2880], openedMinAgo: 4320, body: ROTATION_PLAN },
      description: "ServiceNow change CHG0064109 (Implement): key rotation and container registry read access for the artifact sync user." }), "The change request itself: raised and approved before the work it describes."),
    benign(ct({
      ...pipeline, id: "r7pa19", ts: T(-1505), eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", srcIp: vpcEgress, userAgent: TERRAFORM, severity: "high",
      extra: { ...req({ userName: sync }), ...resp({ "accessKey.accessKeyId": syncKey }) },
      description: `CloudTrail CreateAccessKey for ${sync} by the platform-pipeline-apply role, session pipeline-7733, Terraform, from ${vpcEgress}.`,
    }), "A planned key rotation: the Terraform pipeline's role makes the new key for the artifact sync user from inside the VPC, the user the open change request names, and the key is then used from the build runner."),
    // The look-alike of the grant: a role session, from the same address, attaching an AWS managed policy to a workload's user.
    benign(ct({
      ...pipeline, id: "r7pa35", ts: T(-1504.6), eventName: "AttachUserPolicy", eventSource: "iam.amazonaws.com", srcIp: vpcEgress, userAgent: TERRAFORM, severity: "high",
      extra: req({ userName: sync, policyArn: ECR_READ_POLICY }),
      description: `CloudTrail AttachUserPolicy AmazonEC2ContainerRegistryReadOnly to ${sync} by the platform-pipeline-apply role, session pipeline-7733, Terraform, from ${vpcEgress}.`,
    }), "The same pipeline run attaching a read-only AWS managed policy to the artifact sync user: the user and the policy the open change request names, by the pipeline's role."),
    benign(ct({
      ...iamUser(sync, syncKey), id: "r7pa20", ts: T(-1499), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", srcIp: runner, userAgent: BOTO, readOnly: true, severity: "low",
      description: `CloudTrail GetCallerIdentity by ${sync} with its new access key from the build runner ${runner}, Boto3.`,
    }), "The rotated key's first use: by the user it was made for, from the build runner inside the VPC."),
    // The look-alikes of what the planted key does: a listing of the secrets and a read of one, by a workload that needs it.
    benign(ct({
      ...iamUser(sync, syncKey), id: "r7pa33", ts: T(-1498.5), eventName: "ListSecrets", eventSource: "secretsmanager.amazonaws.com", srcIp: runner, userAgent: BOTO, readOnly: true, severity: "medium",
      description: `CloudTrail ListSecrets by ${sync} from the build runner ${runner}, Boto3.`,
    }), "The sync job finding its secrets at the start of a run, with the user's own new key, from the build runner inside the VPC."),
    benign(ct({
      ...iamUser(sync, syncKey), id: "r7pa34", ts: T(-1498), eventName: "GetSecretValue", eventSource: "secretsmanager.amazonaws.com", srcIp: runner, userAgent: BOTO, readOnly: true, severity: "high",
      extra: req({ secretId: secrets[1] }),
      description: `CloudTrail GetSecretValue ${secrets[1]} by ${sync} from the build runner ${runner}, Boto3.`,
    }), "The sync job reading the key it signs artifacts with: the job this secret exists for, from the build runner inside the VPC. The same secret is read again later by another principal from outside, which is not this."),
    // The one sign of how the key left the build runner: the day before the intrusion it was already in use from the office,
    // with a laptop's CLI. The office firewall has the session that carried the call: which desk, whose, and the office egress it left from.
    benign(web(desk, {
      id: "r7pa36", ts: T(-1420.03), url: "https://sts.us-east-1.amazonaws.com/", domain: "sts.us-east-1.amazonaws.com", dstIp: "198.51.100.90",
      category: "computer-and-internet-info", method: "POST", action: "allow", status: 200, bytesIn: 4_912, bytesOut: 1_736, severity: "informational",
      description: `Firewall URL log: ${desk.host} opened a TLS session to the AWS STS endpoint, allowed.`,
    }), "An engineer's laptop at the office talking to AWS STS: ordinary for a platform engineer. It is worth reading next to the CloudTrail record of the same moment, which shows the build pipeline's key calling STS from the office address this session left from."),
    benign(ct({
      ...builder, id: "r7pa24", ts: T(-1420), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", srcIp: OFFICE, userAgent: CLI_MAC("sts.get-caller-identity"), readOnly: true, severity: "low",
      description: `CloudTrail GetCallerIdentity by the svc-ami-bake access key from the office network, AWS CLI on macOS.`,
    }), "Not the intruder: somebody at the office ran the pipeline's key from a laptop. It shows that a copy of the key existed outside the build runner before the intrusion, which is where a key can be taken from. Worth a question to the platform team, and a finding for the report."),

    ct({ ...a, id: "r7pa04", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the svc-ami-bake access key from ${atk}, AWS CLI.` }),
    ct({ ...a, id: "r7pa05", ts: T(0.4), eventName: "ListUsers", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-users"), readOnly: true, outcome: "failure", errorCode: "AccessDenied", severity: "low", mitre: "T1087.004", tactic: "Discovery",
      description: `CloudTrail ListUsers by svc-ami-bake from ${atk}, AccessDenied.` }),
    ct({ ...a, id: "r7pa06", ts: T(0.9), eventName: "ListRoles", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-roles"), readOnly: true, severity: "medium", mitre: "T1087.004", tactic: "Discovery",
      description: `CloudTrail ListRoles by svc-ami-bake from ${atk}.` }),
    ct({ ...a, id: "r7pa07", ts: T(1.3), eventName: "ListInstanceProfiles", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-instance-profiles"), readOnly: true, severity: "medium", mitre: "T1087.004", tactic: "Discovery",
      description: `CloudTrail ListInstanceProfiles by svc-ami-bake from ${atk}.` }),
    // Looking before launching: what the administrative role is, and what it is allowed to do.
    ct({ ...a, id: "r7pa21", ts: T(2.1), eventName: "GetRole", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.get-role"), readOnly: true, severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ roleName: adminRole }),
      description: `CloudTrail GetRole ${adminRole} by svc-ami-bake from ${atk}.` }),
    ct({ ...a, id: "r7pa22", ts: T(2.5), eventName: "ListAttachedRolePolicies", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-attached-role-policies"), readOnly: true, severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ roleName: adminRole }),
      description: `CloudTrail ListAttachedRolePolicies for ${adminRole} by svc-ami-bake from ${atk}.` }),
    ct({ ...a, id: "r7pa09", ts: T(6), eventName: "RunInstances", eventSource: "ec2.amazonaws.com", userAgent: CLI("ec2.run-instances"), severity: "medium", mitre: "T1548.005", tactic: "Privilege Escalation", extra: launchParams(odd),
      description: `CloudTrail RunInstances by svc-ami-bake from ${atk}, AWS CLI: one ${odd.instanceType}, instance ${odd.instanceId}, instance profile ${adminRole}.` }),
    ec2AssumesRole({
      id: "r7pa10", ts: T(6.4), role: adminRole, instanceId: odd.instanceId, key: adminSession.accessKeyId, severity: "low", mitre: "T1548.005", tactic: "Privilege Escalation",
      description: `CloudTrail AssumeRole by the EC2 service for instance ${odd.instanceId}: role ${adminRole}, session named after the instance.`,
    }),
    // The finding on the listing is made minutes after the call it describes: by then the instance is already launched.
    gd({
      id: "r7pa08", ts: T(7.2), eventTime: T(1.3), findingType: "Discovery:IAMUser/AnomalousBehavior", gdSeverity: 2, title: GD_DISCOVERY,
      srcIp: atk, api: "ListInstanceProfiles", serviceName: "iam.amazonaws.com", callerType: "Remote IP", userAgent: CLI("iam.list-instance-profiles"), resourceType: "AccessKey", userType: "IAMUser", userName: builder.actorName, accessKeyId: builder.accessKeyId,
      severity: "low", mitre: "T1087.004", tactic: "Discovery",
      description: `GuardDuty Discovery:IAMUser/AnomalousBehavior for IAM user svc-ami-bake, API ListInstanceProfiles from ${atk}.`,
    }),
    // While the instance boots, the key asks what is attached to its own user, and is refused. The same call is allowed after the grant.
    ct({ ...a, id: "r7pa25", ts: T(7.6), eventName: "ListAttachedUserPolicies", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-attached-user-policies"), readOnly: true, outcome: "failure", errorCode: "AccessDenied", severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ userName: builder.actorName }),
      description: `CloudTrail ListAttachedUserPolicies for svc-ami-bake by svc-ami-bake itself from ${atk}, AccessDenied.` }),
    ct({ ...adminSession, id: "r7pa26", ts: T(8.6), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", srcIp: oddInstanceIp, userAgent: CLI_EC2("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Privilege Escalation",
      description: `CloudTrail GetCallerIdentity by the ${adminRole} session of instance ${odd.instanceId} from ${oddInstanceIp}, a private address of the build subnet.` }),
    ct({ ...adminSession, id: "r7pa11", ts: T(9), eventName: "AttachUserPolicy", eventSource: "iam.amazonaws.com", srcIp: vpcEgress, userAgent: CLI_EC2("iam.attach-user-policy"), severity: "high", mitre: "T1098.003", tactic: "Privilege Escalation",
      extra: { ...adminSession.extra, ...req({ userName: builder.actorName, policyArn: ADMIN_POLICY }) },
      description: `CloudTrail AttachUserPolicy AdministratorAccess to svc-ami-bake by the ${adminRole} session of instance ${odd.instanceId} from ${vpcEgress}.` }),
    ct({ ...a, id: "r7pa27", ts: T(10), eventName: "ListAttachedUserPolicies", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-attached-user-policies"), readOnly: true, severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ userName: builder.actorName }),
      description: `CloudTrail ListAttachedUserPolicies for svc-ami-bake by svc-ami-bake itself from ${atk}.` }),
    ct({ ...a, id: "r7pa13", ts: T(12), eventName: "TerminateInstances", eventSource: "ec2.amazonaws.com", userAgent: CLI("ec2.terminate-instances"), severity: "medium", mitre: "T1578.003", tactic: "Defense Impairment", extra: ended(odd),
      description: `CloudTrail TerminateInstances ${odd.instanceId} by svc-ami-bake from ${atk}.` }),
    // The finding is made after the call it describes: by then the instance is already ended.
    gd({
      id: "r7pa12", ts: T(13), eventTime: T(9), sessionName: odd.instanceId, findingType: "PrivilegeEscalation:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_PRIVESC,
      srcIp: vpcEgress, asnOrg: "AMAZON-02", api: "AttachUserPolicy", serviceName: "iam.amazonaws.com", callerType: "Remote IP", userAgent: CLI_EC2("iam.attach-user-policy"), resourceType: "AccessKey", userType: "AssumedRole", userName: adminRole, accessKeyId: adminSession.accessKeyId,
      severity: "medium", mitre: "T1098.003", tactic: "Privilege Escalation",
      description: `GuardDuty PrivilegeEscalation:IAMUser/AnomalousBehavior for role ${adminRole}, session ${odd.instanceId}, API AttachUserPolicy from ${vpcEgress}.`,
    }),
    ct({ ...a, id: "r7pa14", ts: T(14), eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.create-access-key"), severity: "high", mitre: "T1098.001", tactic: "Persistence",
      extra: { ...req({ userName: glass }), ...resp({ "accessKey.accessKeyId": glassKey }) },
      description: `CloudTrail CreateAccessKey for ${glass} by svc-ami-bake from ${atk}.` }),
    gd({
      id: "r7pa28", ts: T(17.5), eventTime: T(14), findingType: "Persistence:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_PERSISTENCE,
      srcIp: atk, api: "CreateAccessKey", serviceName: "iam.amazonaws.com", callerType: "Remote IP", userAgent: CLI("iam.create-access-key"), resourceType: "AccessKey", userType: "IAMUser", userName: builder.actorName, accessKeyId: builder.accessKeyId,
      severity: "medium", mitre: "T1098.001", tactic: "Persistence",
      description: `GuardDuty Persistence:IAMUser/AnomalousBehavior for IAM user svc-ami-bake, API CreateAccessKey from ${atk}.`,
    }),
    // What the new administrator key is used for: it lists the account's secrets and reads two of them.
    ct({ ...g, id: "r7pa15", ts: T(31), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Persistence",
      description: `CloudTrail GetCallerIdentity by ${glass} with the new access key from ${reuse}, Boto3.` }),
    ct({ ...g, id: "r7pa29", ts: T(31.6), eventName: "ListSecrets", eventSource: "secretsmanager.amazonaws.com", readOnly: true, severity: "medium", mitre: "T1555.006", tactic: "Credential Access",
      description: `CloudTrail ListSecrets by ${glass} from ${reuse}, Boto3.` }),
    ...secrets.map((secretId, i) => ct({ ...g, id: `r7pa3${i}`, ts: T(32.4 + i * 0.5), eventName: "GetSecretValue", eventSource: "secretsmanager.amazonaws.com", readOnly: true, severity: "high" as const, mitre: "T1555.006", tactic: "Credential Access",
      extra: req({ secretId }),
      description: `CloudTrail GetSecretValue ${secretId} by ${glass} from ${reuse}, Boto3.` })),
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
    benign(ticket({ id: "r7pv00", ts: T(-2890), table: "change_request", number: "CHG0064087", state: "Closed Complete", caller: "t.harris@nexacorp.com", severity: "informational",
      shortDescription: "Nightly ETL: read access to the curated orders bucket", eventType: "policy_modification",
      plan: { group: "Data Platform", type: "normal", window: [-15, 60], openedMinAgo: 4320, body: "Add s3:GetObject and s3:ListBucket on the curated orders bucket to the customer managed policy etl-nightly-access, for the nightly orders job. Applied by the Terraform pipeline as a new default policy version. Back-out: set the previous version as default." },
      description: "ServiceNow change CHG0064087 (Closed Complete): the etl-nightly-access policy gains read on the curated orders bucket, applied by the Terraform pipeline." }), "The change request itself: raised and approved before the work it describes."),
    benign(ct({
      ...pipeline, id: "r7pv01", ts: T(-2880), eventName: "CreatePolicyVersion", eventSource: "iam.amazonaws.com", srcIp: "10.20.4.12", userAgent: TERRAFORM, severity: "medium",
      extra: { ...req({ policyArn, policyDocument: scoped, setAsDefault: true }), ...resp({ "policyVersion.versionId": "v3", "policyVersion.isDefaultVersion": true }) },
      description: "CloudTrail CreatePolicyVersion on etl-nightly-access by the terraform-apply role from inside the VPC, set as default: version v3, read on the curated orders bucket.",
    }), "The approved policy change: published by the Terraform pipeline role from inside the VPC, and the document adds two S3 read actions on one named bucket."),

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
      id: "r7pv08", ts: T(5.5), eventTime: T(4), findingType: "PrivilegeEscalation:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_PRIVESC,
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

// ══════════════════════════════════════════════════════════════════════════════
// Shared by the families below
// ══════════════════════════════════════════════════════════════════════════════
const OFFICE = "192.0.2.150";
const CONSOLE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
/** A CloudTrail record made by a person: `person` is the human behind an Identity Center session (re-homed per session). */
const ctp = (person: string, o: Ct): TelemetryEvent => ({ ...ct(o), user_email: person });
/** An IAM Identity Center session: the reserved SSO role, the person's address as the session name. */
const sso = (role: string, person: string, key: string) => ({
  actorType: "AssumedRole" as const, actorName: role, sessionIssuerName: role, accessKeyId: key, arn: `arn:aws:sts::${ACCT}:assumed-role/${role}/${person}`,
  extra: { "aws.cloudtrail.userIdentity.sessionContext.sessionIssuer.arn": `arn:aws:iam::${ACCT}:role/aws-reserved/sso.amazonaws.com/${role}` } as Extra,
});
/**
 * A request (and a response) given whole, for the shapes flattened keys cannot carry: an empty array, an empty
 * string, a list of objects. The native module reads both as CloudTrail's own nested objects.
 */
const whole = (request: object, response?: object): Extra => ({
  "aws.cloudtrail.request_parameters": JSON.stringify(request),
  ...(response ? { "aws.cloudtrail.responseElements": JSON.stringify(response) } : {}),
});
/** A request to S3 that carries no credentials: CloudTrail records the caller's account as anonymous. */
const anonymous = { actorType: "Anonymous" as CloudTrailOpts["actorType"], actorName: "" };
/** A bucket policy as CloudTrail records PutBucketPolicy: the document as an object under bucketPolicy, and the empty `policy` sub-resource marker. */
const bucketPolicy = (bucket: string, actions: string[], sid: string): Extra => whole({
  bucketName: bucket,
  bucketPolicy: { Version: "2012-10-17", Statement: [{ Sid: sid, Effect: "Allow", Principal: "*", Action: actions, Resource: [`arn:aws:s3:::${bucket}`, `arn:aws:s3:::${bucket}/*`] }] },
  policy: "",
});
const GD_BPA_OFF = "An IAM entity invoked an API used to disable S3 Block Public Access on a bucket.";
const GD_ANON_GRANTED = "An IAM principal has granted access to an S3 bucket to the internet by changing bucket policies or ACLs.";
const GD_TRAIL_OFF = "AWS CloudTrail logging was disabled.";
const GD_S3_EXFIL = "An IAM entity invoked an S3 API in a suspicious way.";
const GD_S3_DISCOVERY = "An API commonly used to discover S3 objects was invoked in an anomalous way.";
const GD_CNC = "An EC2 instance is querying an IP that is associated with a known command and control server.";
const GD_CREDENTIAL = "An API used to gain access to an AWS environment was invoked in an anomalous way.";

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-s3-public-exposure, team: an engineer opens an exports bucket to the internet, and it is read
// ══════════════════════════════════════════════════════════════════════════════
function s3PolicyExposureTeam(): TelemetryEvent[] {
  const T = at("2026-11-28T10:15:00Z");
  const person = "d.cohen@nexacorp.com";
  const s = sso("AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6", person, "ASIAD3KX7WM9QEXAMPLE");
  const pipeline = roleSession("terraform-apply", "pipeline-9212", "ASIAL5QT2HN8BEXAMPLE");
  const site = "nexacorp-web-assets", exports = "nexacorp-partner-exports";
  const reader = "198.51.100.71", second = "203.0.113.72";
  const mine = { ...s, srcIp: OFFICE, userAgent: CONSOLE };
  const read = (id: string, min: number, from: string, key: string, bytes: number, agent: string) => ct({
    ...anonymous, id, ts: T(min), eventName: "GetObject", eventSource: "s3.amazonaws.com", s3Bucket: exports, s3Key: key, srcIp: from, userAgent: agent, readOnly: true, managementEvent: false, bytes,
    severity: "high", mitre: "T1530", tactic: "Collection",
    description: `CloudTrail data event: GetObject ${key} from ${exports} with no credentials, from ${from}.`,
  });
  return withIncident([
    // The look-alike: the public website's asset bucket, public by design, changed by the pipeline under a change.
    benign(ticket({ id: "r7sa00", ts: T(-3000), table: "change_request", number: "CHG0064120", state: "Closed Complete", caller: "l.ferreira@nexacorp.com", severity: "informational",
      shortDescription: "New public site: asset bucket goes live", eventType: "policy_modification",
      plan: { group: "Web Platform", type: "normal", window: [-15, 90], openedMinAgo: 5760, body: "The asset bucket nexacorp-web-assets serves images, scripts and style sheets of the new public site. Block Public Access is removed from this bucket only and a bucket policy grants s3:GetObject to everyone. Applied by the Terraform pipeline. No other bucket is in scope. Back-out: restore Block Public Access and remove the policy." },
      description: "ServiceNow change CHG0064120 (Closed Complete): the website's asset bucket is made publicly readable for the new site, applied by the Terraform pipeline." }), "The change request itself: raised and approved before the work it describes."),
    benign(ct({
      ...pipeline, id: "r7sa01", ts: T(-2990), eventName: "DeleteBucketPublicAccessBlock", eventSource: "s3.amazonaws.com", srcIp: "10.20.4.13", userAgent: TERRAFORM, severity: "medium",
      extra: whole({ bucketName: site, publicAccessBlock: "" }),
      description: `CloudTrail DeleteBucketPublicAccessBlock on ${site} by the terraform-apply role from inside the VPC.`,
    }), "The website's asset bucket: it serves the public site, so Block Public Access is removed on purpose, by the pipeline role from inside the VPC."),
    benign(ct({
      ...pipeline, id: "r7sa02", ts: T(-2989.5), eventName: "PutBucketPolicy", eventSource: "s3.amazonaws.com", srcIp: "10.20.4.13", userAgent: TERRAFORM, severity: "medium",
      extra: bucketPolicy(site, ["s3:GetObject"], "PublicSiteAssets"),
      description: `CloudTrail PutBucketPolicy on ${site} by the terraform-apply role from inside the VPC: s3:GetObject for principal *.`,
    }), "Public read on the website's asset bucket: images, scripts and style sheets every visitor downloads. The bucket named in the change, the pipeline role, read of objects only."),

    // What a public bucket looks like when it is meant to be public: a visitor's browser reads a script of the site, with no credentials.
    benign(ct({
      ...anonymous, id: "r7sa12", ts: T(-1500), eventName: "GetObject", eventSource: "s3.amazonaws.com", s3Bucket: site, s3Key: "assets/app.4c1f7e2a.js", srcIp: "203.0.113.77", userAgent: CONSOLE, readOnly: true, managementEvent: false, bytes: 412_866,
      severity: "high",
      description: `CloudTrail data event: GetObject assets/app.4c1f7e2a.js from ${site} with no credentials, from 203.0.113.77.`,
    }), "A visitor's browser loading a script of the public site: the bucket the change made public on purpose, an object of the site, a browser's user agent."),

    ctp(person, { ...mine, id: "r7sa03", ts: T(0), eventName: "DeleteBucketPublicAccessBlock", eventSource: "s3.amazonaws.com", severity: "medium", mitre: "T1685", tactic: "Defense Impairment",
      extra: { ...s.extra, ...whole({ bucketName: exports, publicAccessBlock: "" }) },
      description: `CloudTrail DeleteBucketPublicAccessBlock on ${exports} by the DataEngineer Identity Center session of ${person} from the office, through the console.` }),
    gd({
      id: "r7sa04", ts: T(1.5), eventTime: T(0), sessionName: person, findingType: "Policy:S3/BucketBlockPublicAccessDisabled", gdSeverity: 2, title: GD_BPA_OFF,
      srcIp: OFFICE, api: "DeleteBucketPublicAccessBlock", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: exports, userType: "AssumedRole", userName: s.actorName, accessKeyId: s.accessKeyId,
      severity: "low", mitre: "T1685", tactic: "Defense Impairment",
      description: `GuardDuty Policy:S3/BucketBlockPublicAccessDisabled for bucket ${exports}, API DeleteBucketPublicAccessBlock by the DataEngineer session.`,
    }),
    ctp(person, { ...mine, id: "r7sa05", ts: T(2), eventName: "PutBucketPolicy", eventSource: "s3.amazonaws.com", severity: "medium", mitre: "T1530", tactic: "Collection",
      extra: { ...s.extra, ...bucketPolicy(exports, ["s3:GetObject", "s3:ListBucket"], "PartnerPickup") },
      description: `CloudTrail PutBucketPolicy on ${exports} by the same session from the office: s3:GetObject and s3:ListBucket for principal *.` }),
    gd({
      id: "r7sa06", ts: T(3.5), eventTime: T(2), sessionName: person, findingType: "Policy:S3/BucketAnonymousAccessGranted", gdSeverity: 8, title: GD_ANON_GRANTED,
      srcIp: OFFICE, api: "PutBucketPolicy", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: exports, userType: "AssumedRole", userName: s.actorName, accessKeyId: s.accessKeyId,
      severity: "high", mitre: "T1530", tactic: "Collection",
      description: `GuardDuty Policy:S3/BucketAnonymousAccessGranted for bucket ${exports}, API PutBucketPolicy by the DataEngineer session.`,
    }),
    ct({ ...anonymous, id: "r7sa07", ts: T(95), eventName: "ListObjects", eventSource: "s3.amazonaws.com", s3Bucket: exports, srcIp: reader, userAgent: "python-requests/2.32.3", readOnly: true, managementEvent: false,
      severity: "medium", mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail data event: ListObjects on ${exports} with no credentials, from ${reader}.` }),
    read("r7sa08", 95.4, reader, "2026/11/partner-a/customers_full.csv", 48_213_770, "python-requests/2.32.3"),
    read("r7sa09", 95.9, reader, "2026/11/partner-a/invoices_q3.csv", 12_604_118, "python-requests/2.32.3"),
    read("r7sa10", 96.3, reader, "2026/10/partner-b/contracts_signed.zip", 96_880_402, "python-requests/2.32.3"),
    read("r7sa11", 171, second, "2026/11/partner-a/customers_full.csv", 48_213_770, "curl/8.5.0"),
  ], "inc:r7:aws-s3-exposure-team");
}

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-s3-public-exposure, solo: an upload job's key sets a public-read ACL on the originals bucket
// ══════════════════════════════════════════════════════════════════════════════
function s3AclExposureSolo(): TelemetryEvent[] {
  const T = at("2026-11-25T04:05:00Z");
  const atk = "192.0.2.122", reader = "203.0.113.74";
  const job = iamUser("svc-media-upload", "AKIAS8MW4KD6PEXAMPLE");
  const bucket = "nexacorp-media-originals";
  const a = { ...job, srcIp: atk, userAgent: BOTO };
  const acl = (canned: string): Extra => whole({ bucketName: bucket, acl: "", "x-amz-acl": canned });
  const read = (id: string, min: number, key: string, bytes: number) => ct({
    ...anonymous, id, ts: T(min), eventName: "GetObject", eventSource: "s3.amazonaws.com", s3Bucket: bucket, s3Key: key, srcIp: reader, userAgent: "Wget/1.21.4", readOnly: true, managementEvent: false, bytes,
    severity: "high", mitre: "T1530", tactic: "Collection",
    description: `CloudTrail data event: GetObject ${key} from ${bucket} with no credentials, from ${reader}.`,
  });
  return withIncident([
    benign(ct({
      ...job, id: "r7sb00", ts: T(-700), eventName: "PutBucketAcl", eventSource: "s3.amazonaws.com", srcIp: "10.20.6.21", userAgent: "aws-sdk-java/2.28.16 Linux/5.10.227 OpenJDK_64-Bit_Server_VM/21.0.5", severity: "medium",
      extra: acl("private"),
      description: `CloudTrail PutBucketAcl on ${bucket} by svc-media-upload from the media server 10.20.6.21: canned ACL private.`,
    }), "The upload service re-applying the private ACL at deployment, from its own server: the canned ACL is private."),

    ct({ ...a, id: "r7sb01", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the svc-media-upload access key from ${atk}, Boto3.` }),
    ct({ ...a, id: "r7sb02", ts: T(0.5), eventName: "ListBuckets", eventSource: "s3.amazonaws.com", readOnly: true, severity: "low", mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail ListBuckets by svc-media-upload from ${atk}.` }),
    ct({ ...a, id: "r7sb03", ts: T(2), eventName: "DeleteBucketPublicAccessBlock", eventSource: "s3.amazonaws.com", severity: "medium", mitre: "T1685", tactic: "Defense Impairment",
      extra: whole({ bucketName: bucket, publicAccessBlock: "" }),
      description: `CloudTrail DeleteBucketPublicAccessBlock on ${bucket} by svc-media-upload from ${atk}.` }),
    gd({
      id: "r7sb04", ts: T(3.5), eventTime: T(2), findingType: "Policy:S3/BucketBlockPublicAccessDisabled", gdSeverity: 2, title: GD_BPA_OFF,
      srcIp: atk, api: "DeleteBucketPublicAccessBlock", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: bucket, userType: "IAMUser", userName: job.actorName, accessKeyId: job.accessKeyId,
      severity: "low", mitre: "T1685", tactic: "Defense Impairment",
      description: `GuardDuty Policy:S3/BucketBlockPublicAccessDisabled for bucket ${bucket}, API DeleteBucketPublicAccessBlock by svc-media-upload from ${atk}.`,
    }),
    ct({ ...a, id: "r7sb05", ts: T(4), eventName: "PutBucketAcl", eventSource: "s3.amazonaws.com", severity: "medium", mitre: "T1530", tactic: "Collection",
      extra: acl("public-read"),
      description: `CloudTrail PutBucketAcl on ${bucket} by svc-media-upload from ${atk}: canned ACL public-read.` }),
    gd({
      id: "r7sb06", ts: T(5.5), eventTime: T(4), findingType: "Policy:S3/BucketAnonymousAccessGranted", gdSeverity: 8, title: GD_ANON_GRANTED,
      srcIp: atk, api: "PutBucketAcl", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: bucket, userType: "IAMUser", userName: job.actorName, accessKeyId: job.accessKeyId,
      severity: "high", mitre: "T1530", tactic: "Collection",
      description: `GuardDuty Policy:S3/BucketAnonymousAccessGranted for bucket ${bucket}, API PutBucketAcl by svc-media-upload from ${atk}.`,
    }),
    ct({ ...anonymous, id: "r7sb07", ts: T(9), eventName: "ListObjects", eventSource: "s3.amazonaws.com", s3Bucket: bucket, srcIp: reader, userAgent: "Wget/1.21.4", readOnly: true, managementEvent: false,
      severity: "medium", mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail data event: ListObjects on ${bucket} with no credentials, from ${reader}.` }),
    read("r7sb08", 9.5, "masters/2026/launch_film_master.mov", 1_904_338_112),
    read("r7sb09", 14, "masters/2026/product_shoot_raw.zip", 733_190_644),
    read("r7sb10", 17, "contracts/talent_releases_2026.pdf", 4_402_917),
  ], "inc:r7:aws-s3-exposure-solo");
}

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-trail-tamper, team: the trail is narrowed, then stopped; what follows is seen by GuardDuty only
// ══════════════════════════════════════════════════════════════════════════════
function trailNarrowStopTeam(): TelemetryEvent[] {
  const T = at("2026-11-28T22:30:00Z");
  const atk = "192.0.2.123";
  const tool = iamUser("svc-log-shipper", "AKIAC7RN5XQ2LEXAMPLE");
  const trail = "org-audit-trail";
  const engineer = "a.kaplan@nexacorp.com";
  const s = sso("AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35", engineer, "ASIAJ4TW9ZB6MEXAMPLE");
  const a = { ...tool, srcIp: atk, userAgent: BOTO };
  const selectors = (readWriteType: string, dataResources: object[]) => [{ readWriteType, includeManagementEvents: true, dataResources, excludeManagementEventSources: [] }];
  const kept = selectors("All", [{ type: "AWS::S3::Object", values: ["arn:aws:s3:::nexacorp-finance-reports/", "arn:aws:s3:::nexacorp-partner-exports/"] }]);
  const narrowed = selectors("WriteOnly", []);
  return withIncident([
    // The look-alike: a cost change that takes one noisy bucket out of the data events, by a security engineer, under a change.
    benign(ticket({ id: "r7ta00", ts: T(-4400), table: "change_request", number: "CHG0064133", state: "Closed Complete", caller: "r.avraham@nexacorp.com", severity: "informational",
      shortDescription: "CloudTrail cost reduction, build artifacts", eventType: "policy_modification",
      plan: { group: "Security Engineering", type: "normal", window: [-15, 60], openedMinAgo: 7200, body: "Take the build-artifacts bucket out of the S3 data event selectors of org-audit-trail: it produces most of the trail's volume and holds no customer data. Management events and the data events of the finance and partner buckets stay as they are. Done by a security engineer in the console. Back-out: put the previous event selectors back." },
      description: "ServiceNow change CHG0064133 (Closed Complete): the build-artifacts bucket is taken out of the S3 data events of org-audit-trail to cut logging cost." }), "The change request itself: raised and approved before the work it describes."),
    benign(ctp(engineer, {
      ...s, id: "r7ta01", ts: T(-4390), eventName: "GetEventSelectors", eventSource: "cloudtrail.amazonaws.com", srcIp: OFFICE, userAgent: CONSOLE, readOnly: true, severity: "low",
      extra: { ...s.extra, ...req({ trailName: trail }) },
      description: `CloudTrail GetEventSelectors on ${trail} by the SecurityEngineer Identity Center session of ${engineer} from the office.`,
    }), "The security engineer reading the trail's selectors before the approved change, from the office console."),
    benign(ctp(engineer, {
      ...s, id: "r7ta02", ts: T(-4388), eventName: "PutEventSelectors", eventSource: "cloudtrail.amazonaws.com", srcIp: OFFICE, userAgent: CONSOLE, severity: "high",
      extra: { ...s.extra, ...whole({ trailName: trail, eventSelectors: kept }, { eventSelectors: kept }) },
      description: `CloudTrail PutEventSelectors on ${trail} by the same session from the office: management events kept, read and write, S3 data events for two named buckets.`,
    }), "The approved cost change: management events stay on, read and write, and the sensitive buckets keep their data events. Only the build-artifacts bucket is dropped."),
    // The key at its ordinary work: the log shipper runs on the SIEM collector behind the office egress and checks its own key when it starts.
    benign(ct({ ...tool, srcIp: OFFICE, userAgent: BOTO_OTHER, id: "r7ta02b", ts: T(-1440), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low",
      description: "CloudTrail GetCallerIdentity by the svc-log-shipper access key from the office egress, Boto3.",
    }), "The log shipper itself: the collector that uses this key sits behind the office egress and checks the key when its service starts. Same key and same call as the later use from outside; the address and the client are the collector's own."),

    ct({ ...a, id: "r7ta03", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the svc-log-shipper access key from ${atk}, Boto3.` }),
    ct({ ...a, id: "r7ta04", ts: T(0.6), eventName: "DescribeTrails", eventSource: "cloudtrail.amazonaws.com", readOnly: true, severity: "low", mitre: "T1580", tactic: "Discovery",
      description: `CloudTrail DescribeTrails by svc-log-shipper from ${atk}.` }),
    ct({ ...a, id: "r7ta05", ts: T(1), eventName: "GetEventSelectors", eventSource: "cloudtrail.amazonaws.com", readOnly: true, severity: "low", mitre: "T1580", tactic: "Discovery",
      extra: req({ trailName: trail }),
      description: `CloudTrail GetEventSelectors on ${trail} by svc-log-shipper from ${atk}.` }),
    ct({ ...a, id: "r7ta06", ts: T(3), eventName: "PutEventSelectors", eventSource: "cloudtrail.amazonaws.com", severity: "high", mitre: "T1685.002", tactic: "Defense Impairment",
      extra: whole({ trailName: trail, eventSelectors: narrowed }, { eventSelectors: narrowed }),
      description: `CloudTrail PutEventSelectors on ${trail} by svc-log-shipper from ${atk}: management events write-only, no data resources.` }),
    ct({ ...a, id: "r7ta07", ts: T(26), eventName: "StopLogging", eventSource: "cloudtrail.amazonaws.com", severity: "high", mitre: "T1685.002", tactic: "Defense Impairment",
      extra: req({ name: trail }),
      description: `CloudTrail StopLogging on ${trail} by svc-log-shipper from ${atk}.` }),
    gd({
      id: "r7ta08", ts: T(27.5), eventTime: T(26), findingType: "Stealth:IAMUser/CloudTrailLoggingDisabled", gdSeverity: 2, title: GD_TRAIL_OFF,
      srcIp: atk, api: "StopLogging", serviceName: "cloudtrail.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "IAMUser", userName: tool.actorName, accessKeyId: tool.accessKeyId,
      severity: "low", mitre: "T1685.002", tactic: "Defense Impairment",
      description: `GuardDuty Stealth:IAMUser/CloudTrailLoggingDisabled: ${trail} was disabled by svc-log-shipper from ${atk}.`,
    }),
    gd({
      id: "r7ta09", ts: T(44), eventTime: T(42.5), findingType: "Discovery:S3/AnomalousBehavior", gdSeverity: 2, title: GD_S3_DISCOVERY,
      srcIp: atk, api: "ListObjects", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: "nexacorp-finance-reports", userType: "IAMUser", userName: tool.actorName, accessKeyId: tool.accessKeyId,
      severity: "low", mitre: "T1619", tactic: "Discovery",
      description: `GuardDuty Discovery:S3/AnomalousBehavior for bucket nexacorp-finance-reports, API ListObjects by svc-log-shipper from ${atk}.`,
    }),
    gd({
      id: "r7ta10", ts: T(52), eventTime: T(50.5), findingType: "Exfiltration:S3/AnomalousBehavior", gdSeverity: 8, title: GD_S3_EXFIL,
      srcIp: atk, api: "GetObject", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: "nexacorp-finance-reports", userType: "IAMUser", userName: tool.actorName, accessKeyId: tool.accessKeyId,
      severity: "high", mitre: "T1530", tactic: "Collection",
      description: `GuardDuty Exfiltration:S3/AnomalousBehavior for bucket nexacorp-finance-reports, API GetObject by svc-log-shipper from ${atk}.`,
    }),
  ], "inc:r7:aws-trail-tamper-team");
}

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-trail-tamper, solo: an operations session deletes the account's own trail
// ══════════════════════════════════════════════════════════════════════════════
function trailDeleteSolo(): TelemetryEvent[] {
  const T = at("2026-11-24T19:40:00Z");
  const atk = "192.0.2.124";
  const person = "m.levi@nexacorp.com", admin = "j.chen@nexacorp.com";
  const role = "AWSReservedSSO_CloudOps_2e7b90d4c6a1f358";
  const s = sso(role, person, "ASIAX2LD8KR5VEXAMPLE");
  const own = sso(role, admin, "ASIAQ9HM3TC7WEXAMPLE");
  const a = { ...s, srcIp: atk, userAgent: CLI("cloudtrail") };
  const trail = "workload-account-trail";
  return withIncident([
    benign(ticket({ id: "r7tb00", ts: T(-5800), table: "change_request", number: "CHG0064098", state: "Closed Complete", caller: admin, severity: "informational",
      shortDescription: "Remove duplicate trail legacy-dev-trail", eventType: "policy_modification",
      plan: { group: "Cloud Operations", type: "normal", window: [-15, 60], openedMinAgo: 7200, body: "legacy-dev-trail duplicates what the organization trail already records for this account and is billed twice. Delete legacy-dev-trail only; the organization trail is not touched. Done by a cloud administrator in the console. Back-out: recreate the trail from the saved configuration." },
      description: "ServiceNow change CHG0064098 (Closed Complete): the duplicate trail legacy-dev-trail is deleted; the organization trail covers the account." }), "The change request itself: raised and approved before the work it describes."),
    benign(ctp(admin, {
      ...own, id: "r7tb01", ts: T(-5790), eventName: "DeleteTrail", eventSource: "cloudtrail.amazonaws.com", srcIp: OFFICE, userAgent: CONSOLE, severity: "high",
      extra: { ...own.extra, ...req({ name: "legacy-dev-trail" }) },
      description: `CloudTrail DeleteTrail legacy-dev-trail by the CloudOps Identity Center session of ${admin} from the office, through the console.`,
    }), "The approved clean-up: a duplicate trail, named in the change, deleted from the office console by the engineer who raised the change."),

    ctp(person, { ...a, id: "r7tb02", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the CloudOps Identity Center session of ${person} from ${atk}, AWS CLI.` }),
    ctp(person, { ...a, id: "r7tb03", ts: T(0.5), eventName: "ListBuckets", eventSource: "s3.amazonaws.com", userAgent: CLI("s3api.list-buckets"), readOnly: true, severity: "low", mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail ListBuckets by the same session from ${atk}.` }),
    ctp(person, { ...a, id: "r7tb04", ts: T(1.2), eventName: "DescribeTrails", eventSource: "cloudtrail.amazonaws.com", userAgent: CLI("cloudtrail.describe-trails"), readOnly: true, severity: "low", mitre: "T1580", tactic: "Discovery",
      description: `CloudTrail DescribeTrails by the same session from ${atk}.` }),
    ctp(person, { ...a, id: "r7tb05", ts: T(1.6), eventName: "GetTrailStatus", eventSource: "cloudtrail.amazonaws.com", userAgent: CLI("cloudtrail.get-trail-status"), readOnly: true, severity: "low", mitre: "T1580", tactic: "Discovery",
      extra: { ...s.extra, ...req({ name: trail }) },
      description: `CloudTrail GetTrailStatus on ${trail} by the same session from ${atk}.` }),
    ctp(person, { ...a, id: "r7tb06", ts: T(1.9), eventName: "GetEventSelectors", eventSource: "cloudtrail.amazonaws.com", userAgent: CLI("cloudtrail.get-event-selectors"), readOnly: true, severity: "low", mitre: "T1580", tactic: "Discovery",
      extra: { ...s.extra, ...req({ trailName: trail }) },
      description: `CloudTrail GetEventSelectors on ${trail} by the same session from ${atk}.` }),
    ctp(person, { ...a, id: "r7tb07", ts: T(4), eventName: "DeleteTrail", eventSource: "cloudtrail.amazonaws.com", userAgent: CLI("cloudtrail.delete-trail"), severity: "high", mitre: "T1685.002", tactic: "Defense Impairment",
      extra: { ...s.extra, ...req({ name: trail }) },
      description: `CloudTrail DeleteTrail ${trail} by the same session from ${atk}.` }),
    gd({
      id: "r7tb08", ts: T(5.5), eventTime: T(4), sessionName: person, findingType: "Stealth:IAMUser/CloudTrailLoggingDisabled", gdSeverity: 2, title: GD_TRAIL_OFF,
      srcIp: atk, api: "DeleteTrail", serviceName: "cloudtrail.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "AssumedRole", userName: role, accessKeyId: s.accessKeyId,
      severity: "low", mitre: "T1685.002", tactic: "Defense Impairment",
      description: `GuardDuty Stealth:IAMUser/CloudTrailLoggingDisabled: ${trail} was deleted by the CloudOps session from ${atk}.`,
    }),
    gd({
      id: "r7tb09", ts: T(31), eventTime: T(29.5), sessionName: person, findingType: "Exfiltration:S3/AnomalousBehavior", gdSeverity: 8, title: GD_S3_EXFIL,
      srcIp: atk, api: "GetObject", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: "nexacorp-hr-archive", userType: "AssumedRole", userName: role, accessKeyId: s.accessKeyId,
      severity: "high", mitre: "T1530", tactic: "Collection",
      description: `GuardDuty Exfiltration:S3/AnomalousBehavior for bucket nexacorp-hr-archive, API GetObject by the CloudOps session from ${atk}.`,
    }),
  ], "inc:r7:aws-trail-tamper-solo");
}

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-ec2-foothold, team: a runbook key runs a shell document on a workload instance, which then acts
// ══════════════════════════════════════════════════════════════════════════════
function runCommandFootholdTeam(): TelemetryEvent[] {
  const T = at("2026-11-29T01:10:00Z");
  const atk = "192.0.2.125", remote = "203.0.113.76";
  const ops = iamUser("svc-ops-runbook", "AKIAG6ZP3WL9TEXAMPLE");
  const web = "i-0b82e4d6a9c1f7350", batch = "i-07f3a1c5e9d2b8640";
  const role = "web-orders-instance";
  const patch = roleSession("ssm-patch-automation", "patch-window-1129", "ASIAB5KQ8ND2XEXAMPLE");
  const instancePublicIp = "198.51.100.63";
  const inst = { ...roleSession(role, web, "ASIAY7CV4MR3HEXAMPLE"), srcIp: instancePublicIp };
  const a = { ...ops, srcIp: atk };
  const command = (document: string, ids: string[], commandId: string): Extra => whole(
    { instanceIds: ids, documentName: document, parameters: "HIDDEN_DUE_TO_SECURITY_REASONS", interactive: false },
    { command: { commandId, documentName: document, parameters: "HIDDEN_DUE_TO_SECURITY_REASONS", instanceIds: ids, targets: [], status: "Pending", statusDetails: "Pending", interactive: false } },
  );
  const shell = "5d2c8e10-7b41-4f6a-9c3e-a1f0b2d47c95";
  return withIncident([
    // The look-alike: the monthly patch window. The same API on the same instance, a document that patches.
    benign(ticket({ id: "r7ea00", ts: T(-2900), table: "change_request", number: "CHG0064141", state: "Implement", caller: "s.patel@nexacorp.com", severity: "informational",
      shortDescription: "Monthly patch window, web and batch", eventType: "policy_modification",
      plan: { group: "Cloud Operations", window: [-10, 240], openedMinAgo: 2880, body: "Monthly operating system patching of the web-orders and batch instances with the Systems Manager document AWS-RunPatchBaseline (operation Install), started by the patch automation. Instances reboot one at a time behind the load balancer. Back-out: roll the instance back to the pre-patch image." },
      description: "ServiceNow change CHG0064141 (Implement): the monthly patch window runs AWS-RunPatchBaseline on the web-orders and batch instances through Systems Manager." }), "The change request itself: raised and approved before the work it describes."),
    benign(ct({
      ...patch, id: "r7ea01", ts: T(-2880), eventName: "SendCommand", eventSource: "ssm.amazonaws.com", srcIp: "10.20.4.40", userAgent: BOTO, severity: "medium",
      extra: command("AWS-RunPatchBaseline", [web, batch], "c81f3a27-0e5d-4b92-8d64-3f7a9e21b0c6"),
      description: `CloudTrail SendCommand AWS-RunPatchBaseline on ${web} and ${batch} by the ssm-patch-automation role from inside the VPC.`,
    }), "The monthly patch window: the patch automation role, from inside the VPC, the AWS patch document, the two instances the change names."),

    // The one secret this role reads in the ordinary way: the orders service fetches its database credentials when it starts after the patch reboot.
    benign(ct({
      ...roleSession(role, web, "ASIAN4XD7PK2JEXAMPLE"), srcIp: instancePublicIp, id: "r7ea12", ts: T(-2861), eventName: "GetSecretValue", eventSource: "secretsmanager.amazonaws.com", userAgent: BOTO_JOB, readOnly: true, severity: "high",
      extra: req({ secretId: "prod/orders/db-credentials" }),
      description: `CloudTrail GetSecretValue prod/orders/db-credentials by the ${role} session of instance ${web} from ${instancePublicIp}, Boto3.`,
    }), "The orders service reading its own database secret when it starts after the patch reboot: the application's SDK, the one secret this role reads at every start, and nothing listed first."),

    ct({ ...a, id: "r7ea02", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the svc-ops-runbook access key from ${atk}, AWS CLI.` }),
    ct({ ...a, id: "r7ea03", ts: T(0.7), eventName: "DescribeInstanceInformation", eventSource: "ssm.amazonaws.com", userAgent: CLI("ssm.describe-instance-information"), readOnly: true, severity: "low", mitre: "T1580", tactic: "Discovery",
      description: `CloudTrail DescribeInstanceInformation (the instances Systems Manager can reach) by svc-ops-runbook from ${atk}.` }),
    ct({ ...a, id: "r7ea04", ts: T(3), eventName: "SendCommand", eventSource: "ssm.amazonaws.com", userAgent: CLI("ssm.send-command"), severity: "medium", mitre: "T1651", tactic: "Execution",
      extra: command("AWS-RunShellScript", [web], shell),
      description: `CloudTrail SendCommand AWS-RunShellScript on ${web} by svc-ops-runbook from ${atk}.` }),
    ct({ ...a, id: "r7ea05", ts: T(3.6), eventName: "GetCommandInvocation", eventSource: "ssm.amazonaws.com", userAgent: CLI("ssm.get-command-invocation"), readOnly: true, severity: "low", mitre: "T1651", tactic: "Execution",
      extra: req({ commandId: shell, instanceId: web }),
      description: `CloudTrail GetCommandInvocation for the command on ${web} by svc-ops-runbook from ${atk}.` }),
    gdInstance({
      id: "r7ea06", ts: T(7), findingType: "Backdoor:EC2/C&CActivity.B", gdSeverity: 8, title: GD_CNC, srcIp: remote, port: 443, instanceId: web,
      severity: "high", mitre: "T1071.001", tactic: "Command and Control",
      description: `GuardDuty Backdoor:EC2/C&CActivity.B: instance ${web} is querying ${remote}, an address on a threat list, on port 443.`,
    }),
    ct({ ...inst, id: "r7ea07", ts: T(9), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI_EC2("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the ${role} session of instance ${web} from ${instancePublicIp}, AWS CLI.` }),
    ct({ ...inst, id: "r7ea08", ts: T(9.5), eventName: "ListSecrets", eventSource: "secretsmanager.amazonaws.com", userAgent: CLI_EC2("secretsmanager.list-secrets"), readOnly: true, severity: "medium", mitre: "T1555.006", tactic: "Credential Access",
      description: `CloudTrail ListSecrets by the ${role} session of instance ${web} from ${instancePublicIp}.` }),
    ct({ ...inst, id: "r7ea09", ts: T(10), eventName: "GetSecretValue", eventSource: "secretsmanager.amazonaws.com", userAgent: CLI_EC2("secretsmanager.get-secret-value"), readOnly: true, severity: "high", mitre: "T1555.006", tactic: "Credential Access",
      extra: req({ secretId: "prod/orders/db-credentials" }),
      description: `CloudTrail GetSecretValue prod/orders/db-credentials by the ${role} session of instance ${web} from ${instancePublicIp}, AWS CLI.` }),
    ct({ ...inst, id: "r7ea10", ts: T(10.4), eventName: "GetSecretValue", eventSource: "secretsmanager.amazonaws.com", userAgent: CLI_EC2("secretsmanager.get-secret-value"), readOnly: true, severity: "high", mitre: "T1555.006", tactic: "Credential Access",
      extra: req({ secretId: "prod/payments/psp-webhook-signing" }),
      description: `CloudTrail GetSecretValue prod/payments/psp-webhook-signing by the ${role} session of instance ${web} from ${instancePublicIp}, AWS CLI.` }),
    gd({
      id: "r7ea11", ts: T(12), eventTime: T(10), sessionName: web, findingType: "CredentialAccess:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_CREDENTIAL,
      srcIp: instancePublicIp, asnOrg: "AMAZON-02", api: "GetSecretValue", serviceName: "secretsmanager.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "AssumedRole", userName: role, accessKeyId: inst.accessKeyId,
      severity: "medium", mitre: "T1555.006", tactic: "Credential Access",
      description: `GuardDuty CredentialAccess:IAMUser/AnomalousBehavior for role ${role}, API GetSecretValue from ${instancePublicIp}.`,
    }),
  ], "inc:r7:aws-ec2-foothold-team");
}

// ══════════════════════════════════════════════════════════════════════════════
// family cloud-aws-ec2-foothold, solo: a deploy key opens SSH to the world and pushes its own key to an instance
// ══════════════════════════════════════════════════════════════════════════════
function instanceConnectFootholdSolo(): TelemetryEvent[] {
  const T = at("2026-11-23T16:25:00Z");
  const atk = "192.0.2.126";
  const deploy = iamUser("svc-deploy-agent", "AKIAU2XN6QB8DEXAMPLE");
  const engineer = "t.harris@nexacorp.com";
  const s = sso("AWSReservedSSO_PlatformSupport_7d03f5b8a2c64e19", engineer, "ASIAF8WK5TL3ZEXAMPLE");
  const box = "i-0d15c7a3f8e6b2940";
  const role = "report-worker-instance";
  const instancePublicIp = "198.51.100.64";
  const inst = { ...roleSession(role, box, "ASIAM3DR9HQ6KEXAMPLE"), srcIp: instancePublicIp };
  const group = "sg-0a4e7c91b3d2f6850";
  const a = { ...deploy, srcIp: atk };
  const push = (osUser: string, key: string, requestId: string): Extra => whole({ instanceId: box, instanceOSUser: osUser, sSHPublicKey: key }, { requestId, success: true });
  return withIncident([
    benign(ctp(engineer, {
      ...s, id: "r7eb00", ts: T(-1500), eventName: "SendSSHPublicKey", eventSource: "ec2-instance-connect.amazonaws.com", srcIp: OFFICE, userAgent: CLI("ec2-instance-connect.send-ssh-public-key"), severity: "medium",
      extra: { ...s.extra, ...push("ec2-user", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHq7vN2mXc4LpT9yKd0bWfR3sE8uJ6aZgQ1oY5tBn7Cx support-laptop\n", "0f7b2c4e-91a3-4d58-b6e0-7c2a5d38f914") },
      description: `CloudTrail SendSSHPublicKey to ${box} (OS user ec2-user) by the PlatformSupport Identity Center session of ${engineer} from the office.`,
    }), "A support engineer connecting to the report worker with EC2 Instance Connect from the office: a named person's session, during working hours, the instance they support."),

    ct({ ...a, id: "r7eb01", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the svc-deploy-agent access key from ${atk}, AWS CLI.` }),
    ct({ ...a, id: "r7eb02", ts: T(0.8), eventName: "DescribeInstances", eventSource: "ec2.amazonaws.com", userAgent: CLI("ec2.describe-instances"), readOnly: true, severity: "low", mitre: "T1580", tactic: "Discovery",
      description: `CloudTrail DescribeInstances by svc-deploy-agent from ${atk}.` }),
    ct({ ...a, id: "r7eb03", ts: T(3), eventName: "AuthorizeSecurityGroupIngress", eventSource: "ec2.amazonaws.com", userAgent: CLI("ec2.authorize-security-group-ingress"), severity: "medium", mitre: "T1685", tactic: "Defense Impairment",
      extra: whole(
        { groupId: group, ipPermissions: { items: [{ ipProtocol: "tcp", fromPort: 22, toPort: 22, groups: {}, ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] }, ipv6Ranges: {}, prefixListIds: {} }] } },
        { _return: true, securityGroupRuleSet: { items: [{ groupId: group, ipProtocol: "tcp", fromPort: 22, toPort: 22, cidrIpv4: "0.0.0.0/0", isEgress: false }] } },
      ),
      description: `CloudTrail AuthorizeSecurityGroupIngress on ${group} by svc-deploy-agent from ${atk}: TCP 22 from 0.0.0.0/0.` }),
    ct({ ...a, id: "r7eb04", ts: T(4), eventName: "SendSSHPublicKey", eventSource: "ec2-instance-connect.amazonaws.com", userAgent: CLI("ec2-instance-connect.send-ssh-public-key"), severity: "medium", mitre: "T1021.008", tactic: "Lateral Movement",
      extra: push("ec2-user", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBd4mQ8xVt2ZcN6yLr0pHs9KfW3jE7uGa1oT5bXn4MkP ops\n", "a6d19e73-4c2b-48f0-9b57-e3f81c0a2d46"),
      description: `CloudTrail SendSSHPublicKey to ${box} (OS user ec2-user) by svc-deploy-agent from ${atk}.` }),
    ct({ ...inst, id: "r7eb05", ts: T(7), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI_EC2("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the ${role} session of instance ${box} from ${instancePublicIp}, AWS CLI.` }),
    ct({ ...inst, id: "r7eb06", ts: T(7.5), eventName: "ListBuckets", eventSource: "s3.amazonaws.com", userAgent: CLI_EC2("s3api.list-buckets"), readOnly: true, severity: "medium", mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail ListBuckets by the ${role} session of instance ${box} from ${instancePublicIp}.` }),
    ct({ ...inst, id: "r7eb07", ts: T(8), eventName: "ListSecrets", eventSource: "secretsmanager.amazonaws.com", userAgent: CLI_EC2("secretsmanager.list-secrets"), readOnly: true, severity: "medium", mitre: "T1555.006", tactic: "Credential Access",
      description: `CloudTrail ListSecrets by the ${role} session of instance ${box} from ${instancePublicIp}.` }),
    ct({ ...inst, id: "r7eb08", ts: T(8.5), eventName: "GetSecretValue", eventSource: "secretsmanager.amazonaws.com", userAgent: CLI_EC2("secretsmanager.get-secret-value"), readOnly: true, severity: "high", mitre: "T1555.006", tactic: "Credential Access",
      extra: req({ secretId: "prod/reporting/warehouse-reader" }),
      description: `CloudTrail GetSecretValue prod/reporting/warehouse-reader by the ${role} session of instance ${box} from ${instancePublicIp}, AWS CLI.` }),
    gd({
      id: "r7eb09", ts: T(10), eventTime: T(8.5), sessionName: box, findingType: "CredentialAccess:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_CREDENTIAL,
      srcIp: instancePublicIp, asnOrg: "AMAZON-02", api: "GetSecretValue", serviceName: "secretsmanager.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "AssumedRole", userName: role, accessKeyId: inst.accessKeyId,
      severity: "medium", mitre: "T1555.006", tactic: "Credential Access",
      description: `GuardDuty CredentialAccess:IAMUser/AnomalousBehavior for role ${role}, API GetSecretValue from ${instancePublicIp}.`,
    }),
  ], "inc:r7:aws-ec2-foothold-solo");
}

/** A GuardDuty finding about an instance's network connection: the remote host and port, and the instance it names. */
function gdInstance(o: { id: string; ts: string; findingType: string; gdSeverity: number; title: string; srcIp: string; port: number; instanceId: string; severity: TelemetryEvent["severity"]; mitre: string; tactic: string; description: string }): TelemetryEvent {
  const { port, instanceId, ...rest } = o;
  return { ...gd({ ...rest, actionType: "NETWORK_CONNECTION", resourceType: "Instance", extra: { "aws.guardduty.resource.instanceDetails.instanceId": instanceId } }), dst_port: port };
}

/**
 * The outside callers of this round: the intruders' addresses (192.0.2.118 to 192.0.2.139) and the address that reads
 * an open bucket. The office egress, the build VPC's NAT gateway and an instance's own public address are the company's.
 */
const outsidePlaced = (events: TelemetryEvent[]) => placeOutsideCallers(events, ip => /^192\.0\.2\.1(1[89]|[23]\d)$/.test(ip) || ip === "198.51.100.71");

export const CLOUD_R7_AWS_STORIES: AiStoryDef[] = [
  { id: "cloud-aws-iam-privesc-policy-version", title: "Data Job Key Publishes a New Default Version of Its Own Policy, Then Creates an Administrator",
    complexity: "core", family: "cloud-aws-iam-privesc", mode: "solo", companies: AWS_SHOPS, events: authoredFor("rocketstack", outsidePlaced(policyVersionSolo())) },
  { id: "cloud-aws-iam-privesc-passrole-instance", title: "Build Key Launches an Instance with an Administrative Profile, Then the Instance Grants Its Launcher Admin",
    complexity: "advanced", family: "cloud-aws-iam-privesc", mode: "team", companies: AWS_SHOPS, seat: "it", awsHomeRegionHosts: true, events: authoredFor("rocketstack", outsidePlaced(passRoleInstanceTeam())) },
  { id: "cloud-aws-s3-public-exposure-acl", title: "Upload Job Key Sets a Public-Read ACL on the Originals Bucket, Which Is Then Read Without Credentials",
    complexity: "core", family: "cloud-aws-s3-public-exposure", mode: "solo", companies: AWS_SHOPS, events: authoredFor("rocketstack", outsidePlaced(s3AclExposureSolo())) },
  { id: "cloud-aws-s3-public-exposure-bucket-policy", title: "Engineer Removes Block Public Access and Opens an Exports Bucket to Everyone, Then Outside Addresses Read It",
    complexity: "foundation", family: "cloud-aws-s3-public-exposure", mode: "team", companies: AWS_SHOPS, events: authoredFor("rocketstack", outsidePlaced(s3PolicyExposureTeam())) },
  { id: "cloud-aws-trail-tamper-delete", title: "Operations Session Reads the Trail's Settings from a New Address, Then Deletes the Trail",
    complexity: "core", family: "cloud-aws-trail-tamper", mode: "solo", companies: AWS_SHOPS, events: authoredFor("rocketstack", outsidePlaced(trailDeleteSolo())) },
  { id: "cloud-aws-trail-tamper-selectors-stop", title: "Log Shipper Key Narrows the Trail's Event Selectors, Then Stops Logging",
    complexity: "core", family: "cloud-aws-trail-tamper", mode: "team", companies: AWS_SHOPS, events: authoredFor("rocketstack", outsidePlaced(trailNarrowStopTeam())) },
  { id: "cloud-aws-ec2-foothold-instance-connect", title: "Deploy Key Opens SSH to the Internet and Pushes a Key to an Instance, Whose Role Then Reads Secrets",
    complexity: "core", family: "cloud-aws-ec2-foothold", mode: "solo", companies: AWS_SHOPS, events: authoredFor("rocketstack", outsidePlaced(instanceConnectFootholdSolo())) },
  { id: "cloud-aws-ec2-foothold-run-command", title: "Runbook Key Runs a Shell Document on a Web Instance, Whose Role Then Reads Secrets",
    complexity: "core", family: "cloud-aws-ec2-foothold", mode: "team", companies: AWS_SHOPS, events: authoredFor("rocketstack", outsidePlaced(runCommandFootholdTeam())) },
];
