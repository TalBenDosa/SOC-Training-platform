/**
 * Room "cloud-security-monitoring": the AWS investigation of cloud-r3, steps 1 to 5, on one key.
 *
 *   cloud-mx1  the leaked key's owner, the first call from outside, the escalation attempt, what
 *              was read and what was created                                              (fields)
 *              the containment command and what else to remove                            (fields)
 *
 * Rows are CloudTrail records (one JSON object per line, fields trimmed; eventSource omitted). A KQL version over the
 * AWSCloudTrail table needs a dataset entry in src/lib/missions/datasets/index.ts (shared file).
 * Answers are server-side.
 */
import type { MissionTask } from "../types";

const KEY = "AKIA4BFROBOTCI7Q2XMN";
const ACCT = "731942058816";
const USER = "ci-firmware-publisher";
const OUT = "203.0.113.187";
const CI = "198.51.100.77";
const ARN = `arn:aws:iam::${ACCT}:user/${USER}`;

const ct = (t: string, name: string, ip: string, ua: string, extra = "", err = "") =>
  `{"eventTime":"2026-12-02T${t}Z","eventName":"${name}","awsRegion":"eu-west-1","sourceIPAddress":"${ip}","userAgent":"${ua}","userIdentity":{"type":"IAMUser","arn":"${ARN}","accessKeyId":"${KEY}"}${extra}${err ? `,"errorCode":"${err}"` : ""}}`;

const CLI = "aws-cli/2.17.4 Python/3.11.9 Linux/6.8.0 exe/x86_64";
const RUNNER = "aws-sdk-go-v2/1.30.3 os/linux lang/go#1.22.5 md/GOOS#linux";

const TRAIL = [
  `CloudTrail, account ${ACCT}, 2026-12-02, userIdentity.accessKeyId = ${KEY}`,
  ct("", "PutObject", CI, RUNNER, `,"requestParameters":{"bucketName":"bf-fw-releases","key":"r2/fw-4.8.1.bin"}`),
  ct("", "PutObject", CI, RUNNER, `,"requestParameters":{"bucketName":"bf-fw-releases","key":"r2/fw-4.8.1.sha256"}`),
  ct("", "GetCallerIdentity", OUT, CLI),
  ct("", "ListAttachedUserPolicies", OUT, CLI, `,"requestParameters":{"userName":"${USER}"}`, "AccessDenied"),
  ct("", "ListBuckets", OUT, CLI),
  ct("", "CreateUser", OUT, CLI, `,"requestParameters":{"userName":"support-audit"}`, "AccessDenied"),
  ct("", "ListObjects", OUT, CLI, `,"requestParameters":{"bucketName":"bf-fw-signing"}`),
  ct("", "GetObject", OUT, CLI, `,"requestParameters":{"bucketName":"bf-fw-signing","key":"keys/release-signing.pem"}`),
  ct("", "GetObject", OUT, CLI, `,"requestParameters":{"bucketName":"bf-fw-signing","key":"keys/release-signing.pub"}`),
  ct("", "CreateAccessKey", OUT, CLI, `,"requestParameters":{"userName":"${USER}"},"responseElements":{"accessKey":{"accessKeyId":"AKIA4BFROBOTCI9M5LWA","status":"Active"}}`),
  "",
  `${CI} is Brightfeather's CI runner (NAT gateway of the build VPC). The key was committed to a public fork of the firmware repo at 13:58 UTC.`,
].join("\n");

const FIRST = [
  `aws iam update-access-key --user-name ${USER} --access-key-id ${KEY} --status Inactive`,
  `aws iam delete-login-profile --user-name ${USER}`,
  `aws iam delete-user --user-name support-audit`,
  "aws cloudtrail stop-logging --name bf-org-trail",
];
const ALSO = [
  "Deactivate the second key the attacker created, and rotate the release signing key",
  "Delete the support-audit user",
  "Revoke active sessions on the CI runner's role",
  "Nothing else: one key was leaked, and it is now inactive",
];

export const CLOUD_MX1: MissionTask = {
  type: "mission",
  id: "cloud-mx1",
  heading: "One Leaked Key, Followed to the End",
  mentor: "Kofi Sandoval, Cloud Security Analyst",
  story: "GitHub's secret scanning told Brightfeather Robotics that an AWS access key sits in a public fork of the firmware repository. Kofi pulls every CloudTrail record for that key today. \"The key is the identity. Who owns it, when did someone else start using it, what did they try, what did they get, and what did they leave behind?\"",
  objective: "Work cloud-r3's steps on one key: identity, window, what was tried, read and created; then contain.",
  artifacts: [{ id: "trail", title: "CloudTrail records for the key", format: "mono", body: TRAIL }],
  steps: [
    {
      kind: "fields", id: "trace", xp: 45,
      prompt: "1. Name the IAM user that owns the key.\n2. Separate the CI runner's own calls from the outside ones and give the time of the first outside call.\n3. Name the escalation the attacker tried and was denied.\n4. Name the object that matters most among what was read.\n5. Name what the attacker created to keep access.",
      artifactIds: ["trail"],
      fields: [
        { id: "user", label: "IAM user that owns the key", format: "text", accept: [USER], coach: "userIdentity.arn." },
        {
          id: "first", label: "First call from outside (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-12-02 14:27"], tolerance: 0,
          coach: "Ignore the calls from the CI runner's address.",
          traps: [{ value: "2026-12-02 02:10", say: "02:10 is the CI runner publishing a firmware build from its own NAT address, with the Go SDK. That is the key's normal use." }],
        },
        {
          id: "denied", label: "Escalation attempt that was denied (eventName)", format: "choice", options: ["GetCallerIdentity", "ListAttachedUserPolicies", "CreateUser", "CreateAccessKey"], accept: ["CreateUser"],
          traps: [{ value: "ListAttachedUserPolicies", say: "That denied call is discovery: the attacker asking what the key may do. The escalation is the attempt to create a new user." }],
        },
        {
          id: "object", label: "Most sensitive object read (bucket/key)", format: "text",
          accept: ["bf-fw-signing/keys/release-signing.pem", "keys/release-signing.pem", "release-signing.pem"],
          traps: [{ value: "keys/release-signing.pub", say: "A public key is public by design. The .pem is the private signing key." }],
        },
        {
          id: "created", label: "Access key ID the attacker created", format: "text", accept: ["AKIA4BFROBOTCI9M5LWA"],
          coach: "responseElements of CreateAccessKey.",
        },
      ],
      hint: "Same key, two users: split the records by sourceIPAddress and userAgent first.",
      where: "userIdentity.arn; sourceIPAddress and userAgent on each record; errorCode; requestParameters and responseElements.",
      worked: "The key belongs to **ci-firmware-publisher**. The CI runner used it at 02:10 (Go SDK, the NAT address). From **14:27** a stranger used it with the AWS CLI from 203.0.113.187: GetCallerIdentity, a denied ListAttachedUserPolicies, ListBuckets, a denied **CreateUser** (support-audit was never created), then read **bf-fw-signing/keys/release-signing.pem** and created a second key, **AKIA4BFROBOTCI9M5LWA**.",
      debrief: "CreateUser failed, so there is no backdoor user, but CreateAccessKey succeeded: the attacker holds a key you never issued. And the signing key means firmware signed after today cannot be trusted until it is rotated.",
    },
    {
      kind: "fields", id: "contain", xp: 30,
      prompt: "1. Choose the first containment command.\n2. Choose what else must be removed or rotated.",
      artifactIds: ["trail"],
      fields: [
        {
          id: "cmd", label: "First command", format: "choice", options: FIRST, accept: [FIRST[0]],
          traps: [
            { value: FIRST[1], say: "A login profile is a console password. This identity is used through an access key, which stays valid." },
            { value: FIRST[2], say: "The CreateUser call was denied: support-audit does not exist." },
          ],
        },
        {
          id: "also", label: "Also", format: "choice", options: ALSO, accept: [ALSO[0]],
          traps: [{ value: ALSO[3], say: "The attacker created a second key with the first one. Deactivating the leaked key leaves that one working." }],
        },
      ],
      hint: "Step 5 of the reading: cut off the identity the attacker uses, then remove what they created and rotate what they read.",
      where: "The CreateAccessKey and GetObject records.",
      worked: "`aws iam update-access-key ... --status Inactive` on the leaked key, then the same for **AKIA4BFROBOTCI9M5LWA**, rotate the release signing key, and move the CI runner to a role with short-lived credentials so no long-lived key can leak again.",
      debrief: "Root cause is step 6: a long-lived key in a repository. The control change is to give CI a role instead of a key, and to keep secret scanning on forks.",
    },
  ],
};
