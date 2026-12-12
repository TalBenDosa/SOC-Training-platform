/**
 * Solo pools round (2026-12-12), AWS: single-player attacks for the AWS shops (rocketstack, globallogis,
 * quantumbank), told from the defender's side. Every row is a record the company's own products wrote:
 * CloudTrail, GuardDuty, the web server's access log, Okta, and ServiceNow. No tooling, no commands.
 *
 *  1. cloud-aws-leaver-key-still-active (foundation)
 *     An engineer left; the offboarding ticket closed the person's sign-in and laptop but not the IAM user's
 *     long-term access key. Weeks later the key is used from a home broadband address abroad: identity check,
 *     bucket list, then reads from the analytics export bucket (S3 data events are on for that bucket).
 *     Look-alike: a current engineer's key making the same calls from the office.
 *     Reference: AWS IAM User Guide, "Find unused AWS credentials"; MITRE ATT&CK T1078.004.
 *
 *  2. web-env-file-aws-key (foundation)
 *     A status site's web root serves its .env file. A scanner walks the usual secret paths, gets a 200 on
 *     /.env, and the AWS key from that file is used from the scanner's address minutes later:
 *     GetCallerIdentity, ListUsers (denied), ListBuckets. Look-alike: the site's own server using the same key
 *     from the VPC egress. Reference: Palo Alto Networks Unit 42, "Leaked Environment Variables Allow Large-Scale
 *     Extortion Operation in Cloud Environments" (2024-08-15).
 *
 *  3. cloud-aws-root-console-takeover (foundation)
 *     The account's root user has no MFA and a reused password. A root ConsoleLogin with MFAUsed No from an
 *     outside address is followed by ChangePassword and EnableMFADevice from the same console session, which
 *     locks the owners out; GuardDuty raises Policy:IAMUser/RootCredentialUsage and the cloud team opens a
 *     ticket when root asks them for an MFA device they do not hold. Look-alike: an approved root task signed
 *     in from the office inside an approved change window (root MFA enrolment was still an open task, so it also
 *     signs in without MFA: the office, the ticket and the window clear it, not the MFA flag). Reference: AWS CloudTrail User Guide, console sign-in events (root examples);
 *     GuardDuty IAM finding types.
 *
 *  4. cloud-aws-rds-snapshot-shared-out (advanced, Okta shops)
 *     A database administrator's Okta account is pushed into approving a third Okta Verify prompt; the session
 *     signs in to AWS through Okta and, in the DBA role, takes a manual snapshot of the customer database and
 *     adds an outside account to the snapshot's restore attribute. GuardDuty raises
 *     Exfiltration:IAMUser/AnomalousBehavior. Look-alike: the nightly DR job sharing its snapshot with the
 *     company's own DR account under a standing change. Reference: Amazon RDS API Reference,
 *     ModifyDBSnapshotAttribute; MITRE ATT&CK T1537 and T1621.
 *
 * Access keys follow the documentation form (ending EXAMPLE). Evidence: docs/team-stories/solo-pools/.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { cloudTrailEvent, guardDutyFinding, type CloudTrailOpts } from "@/lib/sim/emitters/cloudtrail";
import { oktaMfa, oktaPolicyChallenge, oktaSignIn } from "@/lib/sim/emitters/okta";
import { oktaAppSso } from "./shared";
import { webAccess, type WebSite } from "@/lib/sim/emitters/web";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, OFFICE_EGRESS, authoredFor, benign, placeOutsideCallers, ticket, withIncident } from "../ai-stories/wave4-shared";

const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();
/** A CloudTrail time as the record prints it: whole seconds, no milliseconds. */
const ctTime = (iso: string) => iso.replace(/\.\d{3}Z$/, "Z");
const ACCT = "418772153604";
const AWS_SHOPS = ["rocketstack", "globallogis", "quantumbank"];
const OKTA_AWS_SHOPS = ["rocketstack", "quantumbank"];
const CLI_MAC = (command: string) => `aws-cli/2.17.60 md/awscrt#0.21.2 ua/2.0 os/macos#23.6.0 md/arch#arm64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#${command}`;
const CLI_LINUX = (command: string) => `aws-cli/2.18.4 md/awscrt#0.22.0 ua/2.0 os/linux#6.8.0-48-generic md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#${command}`;
const BOTO_APP = "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.1.109-118.189.amzn2023.x86_64 md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard Botocore/1.35.36";
const BOTO_OUT = "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131";
const CHROME_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const CHROME_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
// GuardDuty one-line statements, as the IAM finding types page words them.
const GD_DISCOVERY = "An API commonly used to discover resources was invoked in an anomalous way.";
const GD_ROOT = "An API was invoked using root user sign-in credentials.";
const GD_EXFIL = "An API commonly used to collect data from an AWS environment was invoked in an anomalous way.";

type Extra = Record<string, string | number | boolean>;
type Ct = Omit<CloudTrailOpts, "companyId">;
/** Drop the authored us-east-1: regional rows render in the company's home Region; IAM and sign-in stay global. */
function homeRegion(e: TelemetryEvent): TelemetryEvent {
  const { "aws.cloudtrail.awsRegion": _r, "cloud.region": _c, ...raw } = e.raw ?? {};
  return { ...e, raw };
}
/** A CloudTrail row. `person` names the person a session or IAM user belongs to, as the companies' own rows do. */
const ct = (o: Ct & { person?: string }): TelemetryEvent => {
  const { person, ...opts } = o;
  const { geo: _geo, ...e } = homeRegion(cloudTrailEvent({ companyId: CX, accountId: ACCT, ...opts }));
  return person ? { ...e, user_email: person } : e;
};
function gd(o: Omit<Parameters<typeof guardDutyFinding>[0], "companyId" | "accountId">): TelemetryEvent {
  const { geo: _geo, ...e } = homeRegion(guardDutyFinding({ companyId: CX, accountId: ACCT, ...o }));
  return { ...e, edr_scope: "non_edr" as const };
}
/** An address inside AWS (a VPC NAT gateway, an instance): Amazon's own network, wherever the company sits. */
const inAws = (e: TelemetryEvent): TelemetryEvent => ({ ...e, geo: { as_org: "AMAZON-02", asn: 16509 } });
const req = (o: Extra): Extra => Object.fromEntries(Object.entries(o).map(([k, v]) => [`aws.cloudtrail.requestParameters.${k}`, v]));
const iamUser = (name: string, key?: string) => ({ actorType: "IAMUser" as const, actorName: name, arn: `arn:aws:iam::${ACCT}:user/${name}`, ...(key ? { accessKeyId: key } : {}) });

/** An ISO time `days` days before `iso`, at second precision (ServiceNow's own date fields). */
function daysBefore(iso: string, days: number): string {
  return new Date(Date.parse(iso) - days * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

// ══════════════════════════════════════════════════════════════════════════════
// 1. cloud-aws-leaver-key-still-active
// ══════════════════════════════════════════════════════════════════════════════
function leaverKey(): TelemetryEvent[] {
  const T = at("2026-11-18T19:40:00Z");
  const leaver = "d.moreau", leaverMail = "d.moreau@nexacorp.com", leaverKey = "AKIAQ7MD3RLW5EXAMPLE";
  const peer = "s.okafor", peerMail = "s.okafor@nexacorp.com", peerKey = "AKIAJ2TP8VNC4EXAMPLE";
  const home = "192.0.2.161";
  const bucket = "nexacorp-analytics-exports";
  const objects = ["exports/customers/2026-10/accounts_full.csv.gz", "exports/customers/2026-10/contracts.csv.gz", "exports/billing/2026-10/invoices.csv.gz"];
  // The leaver's rows name no mailbox: d.moreau is no longer on the roster, so no current employee takes the name.
  const out = { ...iamUser(leaver, leaverKey), srcIp: home };
  const inOffice = { ...iamUser(peer, peerKey), srcIp: OFFICE_EGRESS, person: peerMail };
  return withIncident([
    // The offboarding record: written weeks earlier, it lists what was closed.
    benign(ticket({ id: "lvk00", ts: T(-80), number: "RITM0041877", table: "sc_req_item", state: "Closed Complete", caller: "hr.operations@nexacorp.com", severity: "informational",
      shortDescription: "Leaver: d.moreau, Data Engineering", eventType: "account_modify",
      extra: { "servicenow.description": "Leaver request for d.moreau (Data Engineering), effective on the last working day. Tasks closed: disable the single sign-on account, revoke VPN access, collect the laptop, remove from the Data Engineering distribution list. Requested by HR Operations.", "servicenow.requested_for": "d.moreau@nexacorp.com",
        // Opened and closed weeks before tonight: the row is the record as the SIEM's ServiceNow sync last read it.
        "servicenow.opened_at": daysBefore(T(-80), 26), "servicenow.closed_at": daysBefore(T(-80), 19), "servicenow.sys_updated_on": daysBefore(T(-80), 19) },
      description: "ServiceNow request RITM0041877 (Closed Complete three weeks ago): leaver request for d.moreau of Data Engineering, with the sign-on account, VPN and laptop tasks closed." }),
      "HR's leaver request, completed as written. It lists the sign-on account, the VPN and the laptop; it lists no cloud credentials."),
    // Look-alike: a current engineer's own key, the same calls, from the office.
    benign(ct({ ...inOffice, userAgent: CLI_MAC("sts.get-caller-identity"), id: "lvk01", ts: T(-34), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low",
      description: `CloudTrail GetCallerIdentity by the IAM user ${peer} with access key ${peerKey} from the office egress.` }),
      "A current data engineer checking which identity their CLI uses before the evening export run, from the office."),
    benign(ct({ ...inOffice, userAgent: CLI_MAC("s3.ls"), id: "lvk02", ts: T(-33.5), eventName: "ListBuckets", eventSource: "s3.amazonaws.com", readOnly: true, severity: "low",
      description: `CloudTrail ListBuckets by the IAM user ${peer} with access key ${peerKey} from the office egress.` }),
      "The same engineer listing the buckets from the office: an ordinary first step of their export work."),
    // The leaver's key, used from outside.
    ct({ ...out, userAgent: CLI_MAC("sts.get-caller-identity"), id: "lvk03", ts: T(0), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low",
      mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the IAM user ${leaver} with access key ${leaverKey} from ${home}.` }),
    ct({ ...out, userAgent: CLI_MAC("s3.ls"), id: "lvk04", ts: T(0.7), eventName: "ListBuckets", eventSource: "s3.amazonaws.com", readOnly: true, severity: "low",
      mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail ListBuckets by the IAM user ${leaver} with access key ${leaverKey} from ${home}.` }),
    gd({ id: "lvk05", ts: T(4), eventTime: T(0.7), findingType: "Discovery:IAMUser/AnomalousBehavior", gdSeverity: 2, title: GD_DISCOVERY,
      srcIp: home, api: "ListBuckets", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "IAMUser", userName: leaver, accessKeyId: leaverKey,
      severity: "low", mitre: "T1619", tactic: "Discovery",
      description: `GuardDuty Discovery:IAMUser/AnomalousBehavior (Low) for the IAM user ${leaver}, access key ${leaverKey}, API ListBuckets from ${home}.` }),
    ct({ ...out, userAgent: CLI_MAC("s3.ls"), id: "lvk06", ts: T(5), eventName: "ListObjectsV2", eventSource: "s3.amazonaws.com", readOnly: true, managementEvent: false, s3Bucket: bucket, severity: "low",
      mitre: "T1619", tactic: "Discovery", extra: req({ prefix: "exports/" }),
      description: `CloudTrail data event ListObjectsV2 on ${bucket} (prefix exports/) by the IAM user ${leaver} from ${home}.` }),
    ...objects.map((key, i) => ct({ ...out, userAgent: CLI_MAC("s3.cp"), id: `lvk0${7 + i}`, ts: T(6.5 + i * 1.2), eventName: "GetObject", eventSource: "s3.amazonaws.com", readOnly: true, managementEvent: false,
      s3Bucket: bucket, s3Key: key, bytes: [48_211_903, 9_402_771, 22_610_458][i], severity: "medium", mitre: "T1530", tactic: "Collection",
      description: `CloudTrail data event GetObject ${key} from ${bucket} by the IAM user ${leaver} from ${home}.` })),
  ], "inc:solo-pools:cloud-aws-leaver-key-still-active");
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. web-env-file-aws-key
// ══════════════════════════════════════════════════════════════════════════════
function envFileKey(): TelemetryEvent[] {
  const T = at("2026-11-20T02:12:00Z");
  const site: WebSite = { site: "status.nexacorp.com", host: "web-status-01.nexacorp.com", ip: "10.20.44.31" };
  const scanner = "192.0.2.162";
  const appEgress = "198.51.100.79";
  const appUser = "svc-status-notify", appKey = "AKIAX5HN2QDR8EXAMPLE";
  const UA_SCAN = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
  const probe = (id: string, min: number, path: string, status: number, bytes: number) => webAccess(site, {
    id, ts: T(min), srcIp: scanner, path, status, bytes, ua: UA_SCAN, severity: status === 200 ? "medium" : "low",
    ...(status === 200 ? { mitre: "T1552.001", tactic: "Credential Access" } : { mitre: "T1595.003", tactic: "Reconnaissance" }),
    description: `Web access log: GET ${path} on ${site.site} from ${scanner}, status ${status}, ${bytes} bytes.`,
  });
  const fromApp = { ...iamUser(appUser, appKey), srcIp: appEgress, userAgent: BOTO_APP, person: `${appUser}@nexacorp.com` };
  const fromScanner = { ...iamUser(appUser, appKey), srcIp: scanner, userAgent: BOTO_OUT, person: `${appUser}@nexacorp.com` };
  return withIncident([
    // Look-alike: the status site's own server uses the key on start-up, from the VPC egress.
    benign(inAws(ct({ ...fromApp, id: "envk00", ts: T(-95), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "low",
      description: `CloudTrail GetCallerIdentity by the IAM user ${appUser} with access key ${appKey} from the VPC egress ${appEgress}.` })),
      "The status site's notifier confirming its identity when the service restarts after the nightly patch, from the VPC's own egress address."),
    probe("envk01", 0, "/.git/config", 404, 162),
    probe("envk02", 0.1, "/wp-config.php.bak", 404, 162),
    probe("envk03", 0.2, "/config/.env", 404, 162),
    probe("envk04", 0.3, "/.env", 200, 1184),
    ct({ ...fromScanner, id: "envk05", ts: T(6), eventName: "GetCallerIdentity", eventSource: "sts.amazonaws.com", readOnly: true, severity: "medium",
      mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail GetCallerIdentity by the IAM user ${appUser} with access key ${appKey} from ${scanner}.` }),
    ct({ ...fromScanner, id: "envk06", ts: T(6.4), eventName: "ListUsers", eventSource: "iam.amazonaws.com", readOnly: true, outcome: "failure", errorCode: "AccessDenied", severity: "medium",
      mitre: "T1087.004", tactic: "Discovery",
      extra: { "aws.cloudtrail.errorMessage": `User: arn:aws:iam::${ACCT}:user/${appUser} is not authorized to perform: iam:ListUsers on resource: arn:aws:iam::${ACCT}:user/ because no identity-based policy allows the iam:ListUsers action` },
      description: `CloudTrail ListUsers by the IAM user ${appUser} from ${scanner}, AccessDenied.` }),
    ct({ ...fromScanner, id: "envk07", ts: T(6.9), eventName: "ListBuckets", eventSource: "s3.amazonaws.com", readOnly: true, severity: "medium",
      mitre: "T1619", tactic: "Discovery",
      description: `CloudTrail ListBuckets by the IAM user ${appUser} with access key ${appKey} from ${scanner}.` }),
    gd({ id: "envk08", ts: T(11), eventTime: T(6.9), findingType: "Discovery:IAMUser/AnomalousBehavior", gdSeverity: 2, title: GD_DISCOVERY,
      srcIp: scanner, api: "ListBuckets", serviceName: "s3.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "IAMUser", userName: appUser, accessKeyId: appKey,
      severity: "low", mitre: "T1619", tactic: "Discovery",
      description: `GuardDuty Discovery:IAMUser/AnomalousBehavior (Low) for the IAM user ${appUser}, access key ${appKey}, API ListBuckets from ${scanner}.` }),
  ], "inc:solo-pools:web-env-file-aws-key");
}

// ══════════════════════════════════════════════════════════════════════════════
// 3. cloud-aws-root-console-takeover
// ══════════════════════════════════════════════════════════════════════════════
function rootTakeover(): TelemetryEvent[] {
  const T = at("2026-11-21T23:05:00Z");
  const outside = "192.0.2.163";
  const rootArn = `arn:aws:iam::${ACCT}:root`;
  const root = { actorType: "Root" as const, actorName: "", arn: rootArn };
  const serial = `arn:aws:iam::${ACCT}:mfa/root-account-mfa-device`;
  const login = T(0);
  return withIncident([
    // Look-alike: an approved root-only task, signed in from the office inside its change window.
    benign(ticket({ id: "rct00", ts: T(-300), table: "change_request", number: "CHG0067358", state: "Implement", caller: "m.lindqvist@nexacorp.com", severity: "informational",
      shortDescription: "AWS account: update the alternate billing contact", eventType: "policy_modification",
      plan: { group: "Cloud Platform", type: "standard", window: [-10, 50], openedMinAgo: 1440, body: "Update the alternate billing contact on the production AWS account, a task only the root user can perform. Sign in as root with the password held in the safe (root MFA enrolment is still an open task with Cloud Platform), make the change, sign out. Back-out: restore the previous contact." },
      description: "ServiceNow change CHG0067358 (Implement): update the alternate billing contact on the AWS account, a root-only task, with the root password from the safe." }),
      "The approved change for a task only the root user can do, raised the day before."),
    benign(ct({ ...root, srcIp: OFFICE_EGRESS, userAgent: CHROME_WIN, id: "rct01", ts: T(-292), eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com", mfa: false, severity: "low",
      description: "CloudTrail ConsoleLogin success for the root user from the office egress, MFAUsed No." }),
      "The root sign-in for the approved change: from the office, inside the change window the ticket names, by the team that raised it. Root has no MFA yet, so MFAUsed No is expected here too."),
    // The takeover: one root sign-in, no MFA, from outside.
    ct({ ...root, srcIp: outside, userAgent: CHROME_MAC, id: "rct02", ts: login, eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com", mfa: false, severity: "medium",
      mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail ConsoleLogin success for the root user from ${outside}, MFAUsed No.` }),
    ct({ ...root, srcIp: outside, userAgent: CHROME_MAC, id: "rct03", ts: T(2), eventName: "ChangePassword", eventSource: "iam.amazonaws.com", severity: "high",
      mitre: "T1531", tactic: "Impact",
      extra: { "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate": ctTime(login), "aws.cloudtrail.userIdentity.sessionContext.attributes.mfaAuthenticated": "false" },
      description: `CloudTrail ChangePassword by the root user's console session from ${outside}.` }),
    ct({ ...root, srcIp: outside, userAgent: CHROME_MAC, id: "rct03b", ts: T(3.1), eventName: "CreateVirtualMFADevice", eventSource: "iam.amazonaws.com", severity: "high",
      mitre: "T1098.005", tactic: "Persistence",
      extra: { ...req({ virtualMFADeviceName: "root-account-mfa-device", path: "/" }), "aws.cloudtrail.responseElements.virtualMFADevice.serialNumber": serial, "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate": ctTime(login), "aws.cloudtrail.userIdentity.sessionContext.attributes.mfaAuthenticated": "false" },
      description: `CloudTrail CreateVirtualMFADevice root-account-mfa-device by the root user's console session from ${outside}.` }),
    ct({ ...root, srcIp: outside, userAgent: CHROME_MAC, id: "rct04", ts: T(3.5), eventName: "EnableMFADevice", eventSource: "iam.amazonaws.com", severity: "high",
      mitre: "T1098.005", tactic: "Persistence",
      extra: { ...req({ userName: "AWS ROOT USER", serialNumber: serial }), "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate": ctTime(login), "aws.cloudtrail.userIdentity.sessionContext.attributes.mfaAuthenticated": "false" },
      description: `CloudTrail EnableMFADevice for the root user by its console session from ${outside}, serial number root-account-mfa-device.` }),
    gd({ id: "rct05", ts: T(9), eventTime: T(3.5), findingType: "Policy:IAMUser/RootCredentialUsage", gdSeverity: 2, title: GD_ROOT,
      srcIp: outside, api: "EnableMFADevice", serviceName: "iam.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "Root",
      severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `GuardDuty Policy:IAMUser/RootCredentialUsage (Low): API EnableMFADevice invoked with root credentials from ${outside}.` }),
    ticket({ id: "rct06", ts: T(42), number: "INC0093120", state: "New", caller: "m.lindqvist@nexacorp.com", severity: "high",
      shortDescription: "AWS root sign-in fails with the password from the safe", eventType: "policy_modification", mitre: "T1531", tactic: "Impact",
      description: "ServiceNow incident INC0093120: the cloud platform team tried to sign in as root for a billing check; the root password from the safe is rejected at the first step of the sign-in. Nobody on the team changed it." }),
  ], "inc:solo-pools:cloud-aws-root-console-takeover");
}

// ══════════════════════════════════════════════════════════════════════════════
// 4. cloud-aws-rds-snapshot-shared-out (Okta shops)
// ══════════════════════════════════════════════════════════════════════════════
function rdsSnapshotShare(): TelemetryEvent[] {
  const T = at("2026-11-25T01:20:00Z");
  const dba = "r.haddad@nexacorp.com";
  const outside = "192.0.2.153";
  const role = "okta-dba-federated", session = dba, key = "ASIAV3RL7KD2PEXAMPLE";
  const drRole = "rds-dr-copy", drSession = "dr-nightly", drKey = "ASIAH6QW2ZT9MEXAMPLE";
  const outsideAcct = "111122223333", drAcct = "210987654321";
  const db = "prod-customers-db";
  const snap = "prod-customers-db-manual-1125", drSnap = "prod-customers-db-dr-1125";
  const okta = { companyId: CX, user: dba, srcIp: outside, sessionId: "102dbaS7vQm1RkT3x9LpZ2wQe", userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", geo: { country: "France", city: "Paris" } };
  const sess = { actorType: "AssumedRole" as const, actorName: role, sessionIssuerName: role, arn: `arn:aws:sts::${ACCT}:assumed-role/${role}/${session}`, accessKeyId: key, srcIp: outside, userAgent: CHROME_WIN, person: dba };
  const drSess = { actorType: "AssumedRole" as const, actorName: drRole, sessionIssuerName: drRole, arn: `arn:aws:sts::${ACCT}:assumed-role/${drRole}/${drSession}`, accessKeyId: drKey, srcIp: "192.0.2.164", userAgent: CLI_LINUX("rds.modify-db-snapshot-attribute") };
  return withIncident([
    // Look-alike: the standing DR change shares the nightly snapshot with the company's own DR account.
    benign(ticket({ id: "rds00", ts: T(-70), table: "change_request", number: "CHG0061902", state: "Implement", caller: "p.novak@nexacorp.com", severity: "informational",
      shortDescription: "Nightly DR copy of the customer database snapshot", eventType: "policy_modification",
      plan: { group: "Database Operations", type: "standard", window: [-15, 120], openedMinAgo: 43200, body: `Standing change. Each night the DR job takes a manual snapshot of ${db}, adds the disaster-recovery account ${drAcct} to the snapshot's restore attribute, and the DR account copies it. Runs from the DR runner with the rds-dr-copy role. Back-out: remove the DR account from the attribute.` },
      description: `ServiceNow standing change CHG0061902: the nightly DR job snapshots ${db} and shares the snapshot with the company's DR account ${drAcct}.` }),
      "The standing change behind the nightly DR share, approved long ago and run every night."),
    benign(inAws(ct({ ...drSess, id: "rds01", ts: T(-60), eventName: "CreateDBSnapshot", eventSource: "rds.amazonaws.com", severity: "low",
      extra: req({ dBSnapshotIdentifier: drSnap, dBInstanceIdentifier: db }),
      description: `CloudTrail CreateDBSnapshot ${drSnap} of ${db} by the rds-dr-copy role session dr-nightly.` })),
      "The DR job's nightly snapshot, from the DR runner, under the standing change."),
    benign(inAws(ct({ ...drSess, id: "rds02", ts: T(-48), eventName: "ModifyDBSnapshotAttribute", eventSource: "rds.amazonaws.com", severity: "low",
      extra: req({ dBSnapshotIdentifier: drSnap, attributeName: "restore", "valuesToAdd.0": drAcct }),
      description: `CloudTrail ModifyDBSnapshotAttribute on ${drSnap}: restore attribute, account ${drAcct} added, by the rds-dr-copy role session dr-nightly.` })),
      "The DR job adding the company's own disaster-recovery account to its snapshot, as the standing change describes."),
    // The DBA's Okta account: two pushes rejected, a third approved, all from one outside address.
    oktaPolicyChallenge({ ...okta, id: "rds03", ts: T(0), severity: "low", mitre: "T1078", tactic: "Initial Access",
      description: `Okta sign-on policy CHALLENGE for ${dba} from ${outside}: the password was accepted and a second factor was required.` }),
    oktaMfa({ ...okta, id: "rds04", ts: T(0.2), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "low",
      description: `Okta Verify push sent to ${dba} for the sign-in from ${outside}.` }),
    oktaMfa({ ...okta, id: "rds05", ts: T(0.9), result: "denied", severity: "medium", mitre: "T1621", tactic: "Credential Access",
      description: `${dba} rejected the Okta Verify push for the sign-in from ${outside}.` }),
    oktaMfa({ ...okta, id: "rds06", ts: T(2.1), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "low",
      description: `A second Okta Verify push was sent to ${dba} for a new sign-in from ${outside}.` }),
    oktaMfa({ ...okta, id: "rds07", ts: T(2.8), result: "denied", severity: "medium", mitre: "T1621", tactic: "Credential Access",
      description: `${dba} rejected the second push for the sign-in from ${outside}.` }),
    oktaMfa({ ...okta, id: "rds08", ts: T(4.6), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "low",
      description: `A third Okta Verify push was sent to ${dba} for a sign-in from ${outside}.` }),
    oktaMfa({ ...okta, id: "rds09", ts: T(5.1), result: "approved", severity: "high", mitre: "T1621", tactic: "Credential Access",
      description: `${dba} approved the third Okta Verify push, for the sign-in from ${outside}.` }),
    oktaSignIn({ ...okta, id: "rds10", ts: T(5.2), mfaUsed: true, severity: "high", mitre: "T1078", tactic: "Initial Access",
      description: `Okta session started for ${dba} from ${outside} after the approved push.` }),
    oktaAppSso({ ...okta, id: "rds11", ts: T(6), mitre: "T1078.004", tactic: "Initial Access", app: "Amazon Web Services", severity: "medium",
      description: `${dba}'s Okta session from ${outside} signed in to the Amazon Web Services app.` }),
    // The Okta AWS app posts the SAML assertion: STS issues the DBA role session the console then uses.
    ct({ ...iamUser(dba), srcIp: outside, userAgent: CHROME_WIN, person: dba, id: "rds11b", ts: T(6.05), eventName: "AssumeRoleWithSAML", eventSource: "sts.amazonaws.com", severity: "medium",
      mitre: "T1078.004", tactic: "Initial Access",
      extra: { "aws.cloudtrail.userIdentity.type": "SAMLUser", ...req({ roleArn: `arn:aws:iam::${ACCT}:role/${role}`, principalArn: `arn:aws:iam::${ACCT}:saml-provider/Okta`, durationSeconds: 3600 }),
        "aws.cloudtrail.responseElements.credentials.accessKeyId": key },
      description: `CloudTrail AssumeRoleWithSAML for ${dba} into the ${role} role from ${outside}, through the Okta SAML provider.` }),
    // In AWS, as the DBA role: look at the database, snapshot it, share the snapshot out.
    ct({ ...sess, id: "rds12", ts: T(8), eventName: "DescribeDBInstances", eventSource: "rds.amazonaws.com", readOnly: true, severity: "low",
      mitre: "T1580", tactic: "Discovery",
      extra: { "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate": ctTime(T(6.05)) },
      description: `CloudTrail DescribeDBInstances by the ${role} role session ${session} from ${outside}.` }),
    ct({ ...sess, id: "rds13", ts: T(10), eventName: "CreateDBSnapshot", eventSource: "rds.amazonaws.com", severity: "medium",
      mitre: "T1537", tactic: "Exfiltration",
      extra: { ...req({ dBSnapshotIdentifier: snap, dBInstanceIdentifier: db }), "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate": ctTime(T(6.05)) },
      description: `CloudTrail CreateDBSnapshot ${snap} of ${db} by the ${role} role session ${session} from ${outside}.` }),
    ct({ ...sess, id: "rds14", ts: T(31), eventName: "ModifyDBSnapshotAttribute", eventSource: "rds.amazonaws.com", severity: "high",
      mitre: "T1537", tactic: "Exfiltration",
      extra: { ...req({ dBSnapshotIdentifier: snap, attributeName: "restore", "valuesToAdd.0": outsideAcct }), "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate": ctTime(T(6.05)) },
      description: `CloudTrail ModifyDBSnapshotAttribute on ${snap}: restore attribute, account ${outsideAcct} added, by the ${role} role session ${session} from ${outside}.` }),
    gd({ id: "rds15", ts: T(37), eventTime: T(31), findingType: "Exfiltration:IAMUser/AnomalousBehavior", gdSeverity: 8, title: GD_EXFIL,
      srcIp: outside, api: "ModifyDBSnapshotAttribute", serviceName: "rds.amazonaws.com", callerType: "Remote IP", resourceType: "AccessKey", userType: "AssumedRole", userName: role, accessKeyId: key, sessionName: session,
      severity: "high", mitre: "T1537", tactic: "Exfiltration",
      description: `GuardDuty Exfiltration:IAMUser/AnomalousBehavior (High) for the ${role} role session ${session}, API ModifyDBSnapshotAttribute from ${outside}.` }),
  ], "inc:solo-pools:cloud-aws-rds-snapshot-shared-out");
}

const outsideAws = (ip: string) => /^192\.0\.2\.(153|161|162|163)$/.test(ip);

export const SOLO_POOLS_AWS: AiStoryDef[] = [
  { id: "cloud-aws-leaver-key-still-active", title: "A Former Engineer's AWS Access Key Is Still Active and Reads the Analytics Exports",
    complexity: "foundation", mode: "solo", companies: AWS_SHOPS, officeEgress: OFFICE_EGRESS,
    events: authoredFor("rocketstack", placeOutsideCallers(leaverKey(), outsideAws)) },
  { id: "web-env-file-aws-key", title: "Status Site Serves Its .env File, Then Its AWS Key Is Tried from the Scanner's Address",
    complexity: "foundation", mode: "solo", companies: AWS_SHOPS,
    events: authoredFor("rocketstack", placeOutsideCallers(envFileKey(), outsideAws)) },
  { id: "cloud-aws-root-console-takeover", title: "AWS Root Signs In Without MFA, Changes the Password and Registers a New MFA Device",
    complexity: "foundation", mode: "solo", companies: AWS_SHOPS, officeEgress: OFFICE_EGRESS,
    events: authoredFor("rocketstack", placeOutsideCallers(rootTakeover(), outsideAws)) },
  { id: "cloud-aws-rds-snapshot-shared-out", title: "DBA Approves a Third Push, Then a Customer Database Snapshot Is Shared with an Outside Account",
    complexity: "advanced", mode: "solo", companies: OKTA_AWS_SHOPS, seat: "it",
    events: authoredFor("rocketstack", placeOutsideCallers(rdsSnapshotShare(), outsideAws)) },
];
