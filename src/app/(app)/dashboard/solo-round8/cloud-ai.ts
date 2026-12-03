/**
 * Solo round 8, cloud + AI: two single-player attacks that SUCCEEDED, told from the defender's side (the records
 * the company's own products wrote), never attack tooling. Each is a parametric template re-homed per company by
 * instantiateStory.
 *
 *  1. cloud-aws-console-guess-admin (advanced, AWS shops)
 *     A legacy reporting IAM user with a console password and no MFA is guessed: repeated ConsoleLogin failures from
 *     one outside documentation address, then a ConsoleLogin success with MFAUsed "No" from that address. The console
 *     session mints itself an access key; because the user sits in a group with an over-broad IAM permission it
 *     attaches AdministratorAccess to itself, creates a second IAM user with a login profile as a backdoor, and reads
 *     objects from a reporting data bucket (S3 data events). GuardDuty fires on the anomalous persistence, privilege
 *     escalation and S3 exfiltration behaviour. Look-alikes: a staff member's failed-then-successful console login
 *     WITH MFA from the office, and a Terraform pipeline creating an IAM user (key, policy) under a change ticket.
 *
 *  2. ai-helpdesk-agent-tap-reset (advanced, Azure / Entra shops)
 *     An internal IT help-desk AI agent runs as its own service principal that can issue Temporary Access Passes. A
 *     self-service portal ticket from a low-privilege account (itself signed in from a new outside address) carries
 *     free-text that steers the agent; the agent, with no human approval, issues a TAP for a privileged IT admin
 *     account (Entra audit "Admin registered security info" by the service principal). Minutes later that admin signs
 *     in with the TAP from the outside address, registers a new authenticator, and adds an app credential to a
 *     high-privilege enterprise application (persistence). Look-alikes: the same agent issuing a TAP for a new hire's
 *     first day after an approved ticket, and a real admin's TAP sign-in from the office after a phone replacement.
 *
 * Effects only. No AWS access key value, no Temporary Access Pass value, no injection text, no script. Research and
 * evidence ledgers: docs/team-stories/round8/cloud-aws-console-guess-admin/ and .../ai-helpdesk-agent-tap-reset/.
 */
import type { TelemetryEvent, Severity } from "@/lib/sim/types";
import { cloudTrailEvent, guardDutyFinding, type CloudTrailOpts } from "@/lib/sim/emitters/cloudtrail";
import { entraSignIn, entraAudit } from "@/lib/sim/emitters/entra";
import { servicePrincipalSignIn, type WorkloadIdentity } from "@/lib/sim/emitters/entraWorkload";
import { makeSha256 } from "@/lib/sim/iocs";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, OFFICE_EGRESS, authoredFor, benign, placeOutsideCallers, sentinel, ticket, withIncident } from "../ai-stories/wave4-shared";

const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();

// ══════════════════════════════════════════════════════════════════════════════
// 1. cloud-aws-console-guess-admin
// ══════════════════════════════════════════════════════════════════════════════
const ACCT = "418772153604";
const AWS_SHOPS = ["rocketstack", "globallogis", "quantumbank"];
const CLI = (command: string) => `aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#${command}`;
const BOTO = "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44";
const TERRAFORM = "APN/1.0 HashiCorp/1.0 Terraform/1.9.6 (+https://www.terraform.io) terraform-provider-aws/5.73.0 (+https://registry.terraform.io/providers/hashicorp/aws) m/C aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/iam#1.37.2";
const BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess";
const S3_READ_POLICY = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess";
// The GuardDuty IAM/S3 finding one-line statements, as the finding-types pages word them.
const GD_PERSISTENCE = "An API commonly used to maintain unauthorized access to an AWS environment was invoked in an anomalous way.";
const GD_PRIVESC = "An API commonly used to obtain high-level permissions to an AWS environment was invoked in an anomalous way.";
const GD_S3_EXFIL = "An IAM entity invoked an S3 API in a suspicious way.";

type Extra = Record<string, string | number | boolean>;
type Ct = Omit<CloudTrailOpts, "companyId">;
/** Drop the authored us-east-1 so regional rows render in the company's home Region; IAM and sign-in stay global. */
function homeRegion(e: TelemetryEvent): TelemetryEvent {
  const { "aws.cloudtrail.awsRegion": _r, "cloud.region": _c, ...raw } = e.raw ?? {};
  return { ...e, raw };
}
const ct = (o: Ct): TelemetryEvent => {
  const { geo: _geo, ...e } = homeRegion(cloudTrailEvent({ companyId: CX, accountId: ACCT, ...o }));
  return e;
};
function gd(o: Omit<Parameters<typeof guardDutyFinding>[0], "companyId" | "accountId">): TelemetryEvent {
  const { geo: _geo, ...e } = homeRegion(guardDutyFinding({ companyId: CX, accountId: ACCT, ...o }));
  return { ...e, edr_scope: "non_edr" as const };
}
const req = (o: Extra): Extra => Object.fromEntries(Object.entries(o).map(([k, v]) => [`aws.cloudtrail.requestParameters.${k}`, v]));
const resp = (o: Extra): Extra => Object.fromEntries(Object.entries(o).map(([k, v]) => [`aws.cloudtrail.responseElements.${k}`, v]));
const iamUser = (name: string, key?: string) => ({ actorType: "IAMUser" as const, actorName: name, arn: `arn:aws:iam::${ACCT}:user/${name}`, ...(key ? { accessKeyId: key } : {}) });
const roleSession = (role: string, session: string, key: string) => ({
  actorType: "AssumedRole" as const, actorName: role, sessionIssuerName: role, arn: `arn:aws:sts::${ACCT}:assumed-role/${role}/${session}`, accessKeyId: key,
});
/** A failed ConsoleLogin: errorMessage "Failed authentication", MFAUsed No, no errorCode (AWS does not emit one here). */
const consoleFail = (base: Partial<Ct> & { srcIp: string }, id: string, ts: string): TelemetryEvent => ct({
  ...base, id, ts, eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com", outcome: "failure", errorCode: "", mfa: false, severity: "low",
  mitre: "T1110.001", tactic: "Credential Access",
  extra: { "aws.cloudtrail.errorMessage": "Failed authentication" },
  description: `CloudTrail ConsoleLogin failure for the IAM user reporting-legacy from ${base.srcIp}, MFAUsed No.`,
});
/** A staff look-alike console failure (MFA user): same ConsoleLogin shape, from the office, marked benign. */
function consoleFailStaff(id: string, ts: string, ip: string): TelemetryEvent {
  return benign(ct({ ...iamUser("reports-analyst"), srcIp: ip, userAgent: BROWSER, id, ts, eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com", outcome: "failure", errorCode: "", mfa: true, severity: "low",
    extra: { "aws.cloudtrail.errorMessage": "Failed authentication" },
    description: "CloudTrail ConsoleLogin failure for the IAM user reports-analyst from the office egress, MFAUsed Yes." }),
    "A staff reporting user mistyping their password once from the office, with MFA enabled: the ordinary first-try miss.");
}

function consoleGuessAdmin(): TelemetryEvent[] {
  const T = at("2026-11-24T21:05:00Z");
  const atk = "192.0.2.64", reuse = "192.0.2.65";
  const legacy = "reporting-legacy", backdoor = "reporting-ops2";
  const adminKey = "AKIARPT7X9QB2EXAMPLE";          // minted in the console session, used by every later programmatic row
  const backdoorKey = "AKIAB4KD6N3V7EXAMPLE";
  const bucket = "rocketstack-reporting-exports";
  const objects = ["finance/2026/q3-revenue-by-account.csv", "finance/2026/collections-aging.csv"];
  const svc = "svc-report-export", svcKey = "AKIAEXPZ8K3M4EXAMPLE";
  const vpcEgress = "198.51.100.61";
  const attacker = { ...iamUser(legacy), srcIp: atk, userAgent: BROWSER };
  const key = { ...iamUser(legacy, adminKey), srcIp: atk, userAgent: CLI("iam") };
  const pipeline = roleSession("terraform-apply", "pipeline-7742", "ASIAW4GT7PD2QEXAMPLE");

  return withIncident([
    // ── Look-alike A: a staff member's failed then successful console login WITH MFA, from the office egress ──
    consoleFailStaff("csa00", T(-640), OFFICE_EGRESS),
    benign(ct({ ...iamUser("reports-analyst"), srcIp: OFFICE_EGRESS, userAgent: BROWSER, id: "csa01", ts: T(-639), eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com", mfa: true, severity: "low",
      description: "CloudTrail ConsoleLogin success for the IAM user reports-analyst from the office egress, MFAUsed Yes." }),
      "A staff reporting user mistyping a password once then signing in with MFA from the office: the same ConsoleLogin operation, from the company address, second factor used."),

    // ── Look-alike B: the Terraform pipeline creates a reporting export user under a change ──
    benign(ticket({ id: "csa02", ts: T(-610), table: "change_request", number: "CHG0066120", state: "Implement", caller: "t.harris@nexacorp.com", severity: "informational",
      shortDescription: "Reporting exports: provision the export service user", eventType: "policy_modification",
      plan: { group: "Data Platform", type: "normal", window: [-15, 60], openedMinAgo: 2880, body: "Provision the reporting export service user svc-report-export for the nightly finance export job: create the user, attach the AWS managed policy AmazonS3ReadOnlyAccess, and create one access key stored in the pipeline secret store. Applied by the Terraform pipeline. Back-out: delete the user and key." },
      description: "ServiceNow change CHG0066120 (Implement): the Terraform pipeline provisions the reporting export service user svc-report-export with S3 read-only and one access key." }),
      "The change request itself: raised and approved before the pipeline work it describes."),
    benign(ct({ ...pipeline, srcIp: vpcEgress, userAgent: TERRAFORM, id: "csa03", ts: T(-600), eventName: "CreateUser", eventSource: "iam.amazonaws.com", severity: "medium",
      extra: req({ userName: svc }),
      description: `CloudTrail CreateUser ${svc} by the terraform-apply role from inside the VPC.` }),
      "The approved provisioning: the pipeline role creates the export service user named in the change, from inside the VPC."),
    benign(ct({ ...pipeline, srcIp: vpcEgress, userAgent: TERRAFORM, id: "csa04", ts: T(-599.6), eventName: "AttachUserPolicy", eventSource: "iam.amazonaws.com", severity: "medium",
      extra: req({ userName: svc, policyArn: S3_READ_POLICY }),
      description: `CloudTrail AttachUserPolicy AmazonS3ReadOnlyAccess to ${svc} by the terraform-apply role from inside the VPC.` }),
      "A scoped managed policy (S3 read-only) attached by the pipeline role under the change, to a service user, from inside the VPC."),
    benign(ct({ ...pipeline, srcIp: vpcEgress, userAgent: TERRAFORM, id: "csa05", ts: T(-599), eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", severity: "medium",
      extra: { ...req({ userName: svc }), ...resp({ "accessKey.accessKeyId": svcKey, "accessKey.userName": svc, "accessKey.status": "Active" }) },
      description: `CloudTrail CreateAccessKey for ${svc} by the terraform-apply role from inside the VPC.` }),
      "The access key the change provisions, minted by the pipeline role for the service user, from inside the VPC."),
    benign(ct({ ...iamUser(svc, svcKey), srcIp: vpcEgress, userAgent: BOTO, id: "csa06", ts: T(-560), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low",
      description: `CloudTrail GetCallerIdentity by the new service user ${svc} from inside the VPC on its first run.` }),
      "The service user's first run with the key the pipeline minted: the nightly job confirming its identity, from inside the VPC."),

    // ── Attack: the legacy reporting user is guessed from one outside address (a loop of failures, then a hit) ──
    ...Array.from({ length: 10 }, (_, i) => consoleFail(attacker, `csaf${i}`, T(i * 0.4))),
    ct({ ...attacker, id: "csa10", ts: T(4.6), eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com", mfa: false, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail ConsoleLogin success for the IAM user ${legacy} from ${atk}, MFAUsed No.` }),

    // The console session mints itself a long-term access key (persistence).
    ct({ ...attacker, id: "csa11", ts: T(6), eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", severity: "medium", mitre: "T1098.001", tactic: "Persistence",
      extra: { ...req({ userName: legacy }), ...resp({ "accessKey.accessKeyId": adminKey, "accessKey.userName": legacy, "accessKey.status": "Active" }) },
      description: `CloudTrail CreateAccessKey for ${legacy} by its own console session from ${atk}.` }),
    gd({ id: "csa12", ts: T(9), eventTime: T(6), findingType: "Persistence:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_PERSISTENCE,
      srcIp: atk, api: "CreateAccessKey", serviceName: "iam.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "IAMUser", userName: legacy, accessKeyId: adminKey,
      severity: "medium", mitre: "T1098.001", tactic: "Persistence",
      description: `GuardDuty Persistence:IAMUser/AnomalousBehavior for IAM user ${legacy}, API CreateAccessKey from ${atk}.` }),

    // Discovery, then self-escalation through the over-broad group permission.
    ct({ ...key, id: "csa13", ts: T(10), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", userAgent: CLI("sts.get-caller-identity"), readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the new ${legacy} access key from ${atk}, AWS CLI.` }),
    ct({ ...key, id: "csa14", ts: T(10.6), eventName: "ListGroupsForUser", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-groups-for-user"), readOnly: true, severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ userName: legacy }),
      description: `CloudTrail ListGroupsForUser ${legacy} by ${legacy} from ${atk}.` }),
    ct({ ...key, id: "csa15", ts: T(11.1), eventName: "ListAttachedUserPolicies", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.list-attached-user-policies"), readOnly: true, severity: "low", mitre: "T1069.003", tactic: "Discovery",
      extra: req({ userName: legacy }),
      description: `CloudTrail ListAttachedUserPolicies for ${legacy} by ${legacy} from ${atk}.` }),
    ct({ ...key, id: "csa16", ts: T(13), eventName: "AttachUserPolicy", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.attach-user-policy"), severity: "medium", mitre: "T1098.003", tactic: "Privilege Escalation",
      extra: req({ userName: legacy, policyArn: ADMIN_POLICY }),
      description: `CloudTrail AttachUserPolicy AdministratorAccess to ${legacy} by ${legacy} from ${atk}.` }),
    gd({ id: "csa17", ts: T(15.5), eventTime: T(13), findingType: "PrivilegeEscalation:IAMUser/AnomalousBehavior", gdSeverity: 5, title: GD_PRIVESC,
      srcIp: atk, api: "AttachUserPolicy", serviceName: "iam.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "IAMUser", userName: legacy, accessKeyId: adminKey,
      severity: "medium", mitre: "T1098.003", tactic: "Privilege Escalation",
      description: `GuardDuty PrivilegeEscalation:IAMUser/AnomalousBehavior for IAM user ${legacy}, API AttachUserPolicy from ${atk}.` }),

    // Backdoor: a second IAM user with a console login profile.
    ct({ ...key, id: "csa18", ts: T(18), eventName: "CreateUser", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.create-user"), severity: "medium", mitre: "T1136.003", tactic: "Persistence",
      extra: req({ userName: backdoor }),
      description: `CloudTrail CreateUser ${backdoor} by ${legacy} from ${atk}.` }),
    ct({ ...key, id: "csa19", ts: T(18.5), eventName: "CreateLoginProfile", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.create-login-profile"), severity: "medium", mitre: "T1136.003", tactic: "Persistence",
      extra: { ...req({ userName: backdoor, passwordResetRequired: false }), ...resp({ "loginProfile.userName": backdoor, "loginProfile.passwordResetRequired": false }) },
      description: `CloudTrail CreateLoginProfile for ${backdoor} by ${legacy} from ${atk}.` }),
    ct({ ...key, id: "csa20", ts: T(19), eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", userAgent: CLI("iam.create-access-key"), severity: "medium", mitre: "T1098.001", tactic: "Persistence",
      extra: { ...req({ userName: backdoor }), ...resp({ "accessKey.accessKeyId": backdoorKey, "accessKey.userName": backdoor, "accessKey.status": "Active" }) },
      description: `CloudTrail CreateAccessKey for ${backdoor} by ${legacy} from ${atk}.` }),
    ct({ ...iamUser(backdoor, backdoorKey), srcIp: reuse, userAgent: CLI("sts.get-caller-identity"), id: "csa21x", ts: T(21), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low", mitre: "T1078.004", tactic: "Persistence",
      description: `CloudTrail GetCallerIdentity by the new user ${backdoor} with its own key from ${reuse}.` }),

    // The reporting data bucket is read (S3 data events) from the same address.
    ...objects.map((s3Key, i) => ct({ ...key, id: `csa2${1 + i}`, ts: T(24 + i * 0.6), eventName: "GetObject", eventSource: "s3.amazonaws.com", s3Bucket: bucket, s3Key, userAgent: CLI("s3.get-object"),
      readOnly: true, managementEvent: false, bytes: 1_840_552 + i * 220_118, srcIp: reuse, severity: "high", mitre: "T1530", tactic: "Collection",
      description: `CloudTrail data event: GetObject ${s3Key} from ${bucket} by ${legacy} from ${reuse}.` })),
    gd({ id: "csa23", ts: T(27), eventTime: T(24), findingType: "Exfiltration:S3/AnomalousBehavior", gdSeverity: 8, title: GD_S3_EXFIL,
      srcIp: reuse, api: "GetObject", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "S3Bucket", bucketName: bucket, userType: "IAMUser", userName: legacy, accessKeyId: adminKey,
      severity: "high", mitre: "T1530", tactic: "Collection",
      description: `GuardDuty Exfiltration:S3/AnomalousBehavior for bucket ${bucket}, API GetObject from ${reuse}.` }),
  ], "inc:r8:aws-console-guess-admin");
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. ai-helpdesk-agent-tap-reset
// ══════════════════════════════════════════════════════════════════════════════
const AZURE_SHOPS = ["nexacorp", "medcore"];
const UA_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0";
const TAP_REASON = "Admin registered temporary access pass method for user";
const guid = (seed: string) => {
  const h = makeSha256(`r8ai:${seed}`);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${(8 + (parseInt(h[16], 16) % 4)).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const workloadId = (name: string): WorkloadIdentity => ({ name, objectId: guid(`sp:${name}`), appId: guid(`app:${name}`) });

/** The authentication-details step of a Temporary Access Pass sign-in (the pass satisfies MFA on its own). */
const tapStep = (ts: string) => [{
  authenticationStepDateTime: ts, authenticationMethod: "Temporary Access Pass", authenticationMethodDetail: "Temporary Access Pass",
  succeeded: true, authenticationStepResultDetail: "MFA completed in Azure AD", authenticationStepRequirement: "Multifactor authentication",
}];

/** An Entra audit "Admin registered security info" (a TAP) issued by an application (initiatedBy.app, no caller IP). */
function tapByApp(o: { id: string; ts: string; agent: WorkloadIdentity; targetUpn: string; severity: Severity; description: string; mitre?: string; tactic?: string }): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "o365", vendor: "Microsoft Entra ID", event_type: "account_modify", severity: o.severity,
    user_email: o.targetUpn, ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    description: o.description,
    raw: {
      "azure.auditlogs.category": "AuditLogs",
      "azure.auditlogs.operationName": "Admin registered security info",
      "azure.auditlogs.properties.activityDisplayName": "Admin registered security info",
      "azure.auditlogs.properties.activityDateTime": o.ts,
      "azure.auditlogs.properties.category": "UserManagement",
      "azure.auditlogs.properties.loggedByService": "Authentication Methods",
      "azure.auditlogs.properties.operationType": "Add",
      "azure.auditlogs.properties.result": "success",
      "azure.auditlogs.properties.resultReason": TAP_REASON,
      "azure.auditlogs.properties.correlationId": guid(`corr:${o.id}`),
      "azure.auditlogs.properties.initiatedBy.app.displayName": o.agent.name,
      "azure.auditlogs.properties.initiatedBy.app.servicePrincipalId": o.agent.objectId,
      "azure.auditlogs.properties.initiatedBy.app.appId": o.agent.appId,
      "azure.auditlogs.properties.targetResources[0].type": "User",
      "azure.auditlogs.properties.targetResources[0].userPrincipalName": o.targetUpn,
    },
  };
}
/** An Entra audit "Admin registered security info" (a TAP) issued by a person (an authentication administrator). */
function tapByUser(o: { id: string; ts: string; initiatorUpn: string; initiatorIp: string; targetUpn: string; severity: Severity; description: string }): TelemetryEvent {
  return entraAudit({
    companyId: CX, id: o.id, ts: o.ts, operationName: "Admin registered security info", category: "UserManagement", loggedByService: "Authentication Methods", operationType: "Add",
    initiatedByUpn: o.initiatorUpn, initiatedByIp: o.initiatorIp, targetUpn: o.targetUpn, severity: o.severity, description: o.description,
    extra: { "azure.auditlogs.properties.resultReason": TAP_REASON },
  });
}

function helpdeskAgentTapReset(): TelemetryEvent[] {
  const T = at("2026-11-25T23:40:00Z");
  const atk = "198.51.100.77";
  const agent = workloadId("svc-helpdesk-agent");
  const app = workloadId("erp-finance-connector");    // the high-privilege enterprise application
  const lowPriv = "r.avraham@nexacorp.com";          // the account that filed the steering ticket
  const admin = "l.ferreira@nexacorp.com";           // the privileged IT admin the TAP is issued for
  const authAdmin = "t.harris@nexacorp.com";         // a real authentication administrator (benign look-alike)
  const newHire = "j.chen@nexacorp.com";             // a new hire (benign onboarding look-alike)
  const manager = "d.cohen@nexacorp.com";
  const credKeyId = guid(`cred:${app.name}`);

  return withIncident([
    // ── Look-alike A: the agent issues a TAP for a new hire's first day, after an approved onboarding ticket ──
    benign(ticket({ id: "tap00", ts: T(-1450), table: "sc_req_item", number: "RITM0066701", state: "Closed Complete", caller: manager, severity: "informational",
      shortDescription: "New hire onboarding: Temporary Access Pass for first-day passwordless setup", eventType: "policy_modification",
      extra: { "servicenow.requested_for": newHire, "servicenow.approval": "Approved", "servicenow.assignment_group": "Identity and Access" },
      description: `ServiceNow request RITM0066701 (Closed Complete): first-day Temporary Access Pass for the new hire ${newHire}, approved by the manager for passwordless enrollment.` }),
      "An approved onboarding request: a manager asked for a first-day TAP for a named new hire, closed complete by Identity and Access."),
    benign(tapByApp({ id: "tap01", ts: T(-1440), agent, targetUpn: newHire, severity: "medium",
      description: `Entra audit: the IT help-desk agent registered a Temporary Access Pass for the new hire ${newHire} on their first day.` }),
      "The same help-desk agent issuing a TAP for a new hire under an approved onboarding ticket: a non-privileged target, during business onboarding."),
    benign(entraSignIn({ companyId: CX, id: "tap02", ts: T(-1430), user: newHire, srcIp: OFFICE_EGRESS, app: "My Signins", isInteractive: true, mfa: true, userAgent: UA_BROWSER, os: "Windows 10", browser: "Edge 141.0.0",
      severity: "low", extra: { "azure.signinlogs.properties.authenticationDetails": tapStep(T(-1430)) },
      description: `Entra sign-in for the new hire ${newHire} from the office egress with a Temporary Access Pass, registering passwordless methods on their first day.` }),
      "A new hire signing in with their first-day TAP from the office to enroll passwordless methods: the ordinary onboarding flow."),

    // ── Look-alike B: a real admin's TAP sign-in from the office after a phone replacement, under a ticket ──
    benign(ticket({ id: "tap03", ts: T(-900), table: "incident", number: "INC0066744", state: "Resolved", caller: admin, severity: "low",
      shortDescription: "Lost phone: re-enroll authenticator with a Temporary Access Pass", eventType: "policy_modification",
      extra: { "servicenow.contact_type": "walk-up", "servicenow.u_identity_verification": "in person at the IT desk", "servicenow.assignment_group": "Identity and Access" },
      description: `ServiceNow incident INC0066744 (Resolved): ${admin} replaced a lost phone and was issued a Temporary Access Pass at the IT desk to re-enroll the authenticator, identity checked in person.` }),
      "A walk-up ticket with in-person identity check: the admin lost a phone and needs a TAP to re-enroll, verified at the IT desk."),
    benign(tapByUser({ id: "tap04", ts: T(-890), initiatorUpn: authAdmin, initiatorIp: OFFICE_EGRESS, targetUpn: admin, severity: "medium",
      description: `Entra audit: the authentication administrator ${authAdmin} registered a Temporary Access Pass for ${admin} from the office after the phone-replacement ticket.` }),
      "A named authentication administrator issuing a TAP from the office under a resolved in-person ticket: a human initiator, verified request."),
    benign(entraSignIn({ companyId: CX, id: "tap05", ts: T(-880), user: admin, srcIp: OFFICE_EGRESS, app: "My Signins", isInteractive: true, mfa: true, userAgent: UA_BROWSER, os: "Windows 10", browser: "Edge 141.0.0",
      severity: "low", extra: { "azure.signinlogs.properties.authenticationDetails": tapStep(T(-880)) },
      description: `Entra sign-in for ${admin} from the office egress with a Temporary Access Pass, re-enrolling the authenticator after the phone replacement.` }),
      "The admin signing in with the TAP from the office to re-enroll their authenticator after replacing a phone: the request the ticket describes."),

    // ── Attack: a steering ticket from a low-privilege account turns the agent against a privileged admin ──
    benign(entraSignIn({ companyId: CX, id: "tap06", ts: T(-6), user: lowPriv, srcIp: atk, app: "Office 365 Exchange Online", isInteractive: true, mfa: true, userAgent: UA_BROWSER, os: "Windows 10", browser: "Chrome 141.0.0",
      riskLevel: "medium", riskEventTypes: ["unfamiliarFeatures"], severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra sign-in for ${lowPriv} from ${atk}, a new address for this account, risk medium (unfamiliarFeatures).` }),
      "On its own a single risky sign-in by a low-privilege user: only what follows from the same address makes it the lead."),
    ticket({ id: "tap07", ts: T(0), table: "incident", number: "INC0066802", state: "Resolved", caller: lowPriv, severity: "low", eventType: "policy_modification",
      shortDescription: "Help-desk assistant: access request processed from the self-service portal",
      extra: { "servicenow.contact_type": "self-service", "servicenow.assignment_group": "IT Help Desk Automation", "servicenow.close_code": "Solved (Permanently)",
        "servicenow.work_notes": `Self-service request body processed by the IT help-desk assistant; a Temporary Access Pass was issued for ${admin}. No human approval step was recorded.` },
      description: `ServiceNow incident INC0066802 (Resolved): a self-service portal request from ${lowPriv} was processed by the IT help-desk assistant, which issued a Temporary Access Pass for ${admin} with no human approval.` }),
    tapByApp({ id: "tap08", ts: T(2), agent, targetUpn: admin, severity: "medium", mitre: "T1098.005", tactic: "Persistence",
      description: `Entra audit: the IT help-desk agent registered a Temporary Access Pass for the privileged admin ${admin}, with no human approval recorded.` }),
    sentinel({ id: "tap09", ts: T(4), user: admin, srcIp: atk, severity: "high", subject: "identity", mitre: "T1078.004", tactic: "Persistence",
      alertName: "Temporary Access Pass added to a privileged account",
      detail: "An Admin registered security info audit added a Temporary Access Pass for an account holding a privileged directory role, initiated by an application rather than a Privileged Authentication Administrator.",
      extendedProperties: { TargetUser: admin, InitiatedByApp: agent.name, Reason: TAP_REASON, TicketApproval: "none" },
      description: `Microsoft Sentinel: a Temporary Access Pass was created for the privileged account ${admin} by the application ${agent.name}, with no approval ticket.` }),
    entraSignIn({ companyId: CX, id: "tap10", ts: T(9), user: admin, srcIp: atk, app: "My Signins", isInteractive: true, mfa: true, userAgent: UA_BROWSER, os: "Windows 10", browser: "Chrome 141.0.0",
      riskLevel: "high", riskEventTypes: ["unfamiliarFeatures"], severity: "low", mitre: "T1078.004", tactic: "Persistence",
      extra: { "azure.signinlogs.properties.authenticationDetails": tapStep(T(9)) },
      description: `Entra sign-in for the privileged admin ${admin} from ${atk} with a Temporary Access Pass, risk high (unfamiliarFeatures).` }),
    entraAudit({ companyId: CX, id: "tap11", ts: T(12), operationName: "User registered security info", category: "UserManagement", loggedByService: "Authentication Methods", operationType: "Add",
      initiatedByUpn: admin, initiatedByIp: atk, targetUpn: admin, severity: "medium", mitre: "T1098.005", tactic: "Persistence",
      extra: { "azure.auditlogs.properties.resultReason": "User registered Microsoft Authenticator App with Notification and Code" },
      description: `Entra audit: ${admin} registered a new Microsoft Authenticator method from ${atk}, minutes after the Temporary Access Pass sign-in.` }),
    entraAudit({ companyId: CX, id: "tap12", ts: T(16), operationName: "Add service principal credentials", category: "ApplicationManagement", loggedByService: "Core Directory", operationType: "Update",
      initiatedByUpn: admin, initiatedByIp: atk, severity: "medium", mitre: "T1098.001", tactic: "Persistence",
      extra: {
        "azure.auditlogs.target_resources.display_name": app.name,
        "azure.auditlogs.target_resources.id": app.objectId,
        "data.office365.ModifiedProperties": `[KeyIdentifier=${credKeyId},KeyType=Password,KeyUsage=Verify,DisplayName=portal-sync]`,
      },
      description: `Entra audit: ${admin} added a client secret to the high-privilege enterprise application ${app.name} from ${atk}.` }),
    sentinel({ id: "tap13", ts: T(18), user: admin, srcIp: atk, severity: "medium", subject: "cloud", mitre: "T1098.001", tactic: "Persistence",
      alertName: "New credential added to a privileged application",
      detail: "An Add service principal credentials audit appended a client secret to an application that holds high-privilege Microsoft Graph application permissions, outside a change window.",
      extendedProperties: { Application: app.name, KeyId: credKeyId, AddedBy: admin, CallerIp: atk },
      description: `Microsoft Sentinel: a client secret was added to the privileged application ${app.name} by ${admin} from ${atk}.` }),
    servicePrincipalSignIn({ id: "tap14", ts: T(26), by: app, ip: atk, correlationId: guid("spcorr:tap14"), resource: "Microsoft Graph", keyId: credKeyId,
      severity: "medium", mitre: "T1098.001", tactic: "Persistence",
      description: `Entra service-principal sign-in: ${app.name} authenticated to Microsoft Graph with the newly added client secret from ${atk}.` }),
  ], "inc:r8:ai-helpdesk-agent-tap-reset");
}

// ══════════════════════════════════════════════════════════════════════════════
export const SOLO_R8_CLOUD_AI: AiStoryDef[] = [
  {
    id: "cloud-aws-console-guess-admin",
    title: "Legacy Reporting User Is Guessed, Then Makes Itself an Administrator and a Backdoor User",
    complexity: "advanced", mode: "solo", companies: AWS_SHOPS,
    events: authoredFor("rocketstack", placeOutsideCallers(consoleGuessAdmin(), ip => /^192\.0\.2\.6[45]$/.test(ip))),
  },
  {
    id: "ai-helpdesk-agent-tap-reset",
    title: "Help-Desk AI Agent Is Steered by a Ticket to Issue a Temporary Access Pass for an Admin",
    complexity: "advanced", mode: "solo", companies: AZURE_SHOPS, seat: "it",
    events: helpdeskAgentTapReset(),
  },
];
