/**
 * aws-security (room review wave 2), signature: what can this role really do?
 * Policy evaluation by hand for the stolen ec2-webapp-role session: the default identity policy
 * version (after the attacker's CreatePolicyVersion), the role's permissions boundary, the
 * organization's SCP and a bucket policy. For five API calls the learner decides Allowed or Denied
 * and names the statement that decides each denial, then the one fix that would have stopped the
 * escalation.
 */
import type { MissionTask } from "../types";

const IDENTITY = [
  "$ aws iam get-policy-version --policy-arn arn:aws:iam::482915007733:policy/ec2-webapp-policy --version-id v2",
  "{ \"PolicyVersion\": { \"VersionId\": \"v2\", \"IsDefaultVersion\": true, \"CreateDate\": \"2026-06-11T03:41:07Z\",",
  "  \"Document\": { \"Version\": \"2012-10-17\", \"Statement\": [",
  "    { \"Sid\": \"Everything\", \"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"*\" } ] } } }",
  "",
  "$ aws iam get-policy-version --policy-arn arn:aws:iam::482915007733:policy/ec2-webapp-policy --version-id v1",
  "{ \"PolicyVersion\": { \"VersionId\": \"v1\", \"IsDefaultVersion\": false, \"CreateDate\": \"2025-11-02T10:15:44Z\",",
  "  \"Document\": { \"Version\": \"2012-10-17\", \"Statement\": [",
  "    { \"Sid\": \"AppAssets\", \"Effect\": \"Allow\", \"Action\": [\"s3:GetObject\", \"s3:ListBucket\"],",
  "      \"Resource\": [\"arn:aws:s3:::nexacorp-webapp-assets\", \"arn:aws:s3:::nexacorp-webapp-assets/*\"] },",
  "    { \"Sid\": \"AppLogs\", \"Effect\": \"Allow\", \"Action\": [\"logs:CreateLogStream\", \"logs:PutLogEvents\"], \"Resource\": \"*\" } ] } } }",
].join("\n");

const BOUNDARY = [
  "$ aws iam get-role --role-name ec2-webapp-role --query Role.PermissionsBoundary",
  "{ \"PermissionsBoundaryType\": \"Policy\", \"PermissionsBoundaryArn\": \"arn:aws:iam::482915007733:policy/webapp-boundary\" }",
  "",
  "webapp-boundary (default version):",
  "{ \"Version\": \"2012-10-17\", \"Statement\": [",
  "  { \"Sid\": \"WorkloadServices\", \"Effect\": \"Allow\",",
  "    \"Action\": [\"s3:*\", \"logs:*\", \"ec2:*\", \"cloudtrail:*\", \"iam:GetPolicyVersion\", \"iam:CreatePolicyVersion\"], \"Resource\": \"*\" },",
  "  { \"Sid\": \"NoBucketPolicyEdits\", \"Effect\": \"Deny\", \"Action\": [\"s3:PutBucketPolicy\", \"s3:DeleteBucketPolicy\"], \"Resource\": \"*\" } ] }",
].join("\n");

const SCP = [
  "Organizations SCP \"nexacorp-guardrails\", attached to the Production OU (account 482915007733 is in it), with FullAWSAccess:",
  "{ \"Version\": \"2012-10-17\", \"Statement\": [",
  "  { \"Sid\": \"ApprovedRegionsOnly\", \"Effect\": \"Deny\", \"NotAction\": [\"iam:*\", \"sts:*\", \"organizations:*\", \"cloudfront:*\", \"support:*\"],",
  "    \"Resource\": \"*\", \"Condition\": { \"StringNotEquals\": { \"aws:RequestedRegion\": [\"us-east-1\", \"ap-southeast-1\"] } } },",
  "  { \"Sid\": \"StayInOrg\", \"Effect\": \"Deny\", \"Action\": \"organizations:LeaveOrganization\", \"Resource\": \"*\" } ] }",
].join("\n");

const BUCKET = [
  "$ aws s3api get-bucket-policy --bucket nexacorp-reports --query Policy --output text | jq .",
  "{ \"Version\": \"2012-10-17\", \"Statement\": [",
  "  { \"Sid\": \"OnlyThroughOurEndpoint\", \"Effect\": \"Deny\", \"Principal\": \"*\", \"Action\": \"s3:*\",",
  "    \"Resource\": [\"arn:aws:s3:::nexacorp-reports\", \"arn:aws:s3:::nexacorp-reports/*\"],",
  "    \"Condition\": { \"StringNotEquals\": { \"aws:SourceVpce\": \"vpce-0c41e7a2b9d35f018\" } } } ] }",
  "",
  "(nexacorp-customer-records has no bucket policy; both buckets are in us-east-1.)",
].join("\n");

const CALLS = [
  "Calls to evaluate. Caller: arn:aws:sts::482915007733:assumed-role/ec2-webapp-role/i-0a1b2c3d4e5f67890,",
  "with the stolen session credentials, from 203.0.113.47 on the internet (not through any VPC endpoint).",
  "",
  "C1  s3:GetObject           arn:aws:s3:::nexacorp-customer-records/exports/2026-05.csv   region us-east-1",
  "C2  s3:GetObject           arn:aws:s3:::nexacorp-reports/board/q1-forecast.pdf          region us-east-1",
  "C3  cloudtrail:StopLogging nexacorp-primary-trail                                       region ap-southeast-1",
  "C4  ec2:RunInstances       40 x g5.12xlarge                                             region eu-west-3",
  "C5  iam:CreateUser         backup-admin                                                 (global)",
].join("\n");

const AD = ["Allowed", "Denied"];

export const AWS_MX1: MissionTask = {
  type: "mission",
  id: "aws-mx1",
  heading: "What Can This Role Really Do? Policy Evaluation by Hand",
  story: "The incident lead needs the blast radius of the stolen ec2-webapp-role session before the morning call: what could the attacker actually do with it after the new policy version went live? Saying \"it has *:*, so everything\" is wrong in this account. You have every policy that applies to the call.",
  objective: "Decide each call Allowed or Denied, name the statement that denies it, and the fix that would have stopped the escalation.",
  artifacts: [
    { id: "calls", title: "The five calls to evaluate", format: "mono", body: CALLS },
    { id: "identity", title: "Identity policy ec2-webapp-policy (v2 is default)", format: "mono", body: IDENTITY },
    { id: "boundary", title: "Permissions boundary of ec2-webapp-role", format: "mono", body: BOUNDARY },
    { id: "scp", title: "Service control policy on the account", format: "mono", body: SCP },
    { id: "bucket", title: "Bucket policy of nexacorp-reports", format: "mono", body: BUCKET },
  ],
  steps: [
    {
      kind: "fields",
      id: "evaluate",
      prompt: [
        "1. For each call, look for an explicit Deny that matches it in ANY of the four policies (identity, boundary, SCP, bucket). One match: Denied.",
        "2. If there is no Deny, the call needs an Allow from the identity policy AND from the boundary (and the SCP's FullAWSAccess). Missing from either: Denied.",
        "3. Otherwise: Allowed.",
        "4. For each denied call, type the Sid of the statement that denies it, or \"implicit\" when nothing allows it.",
      ].join("\n"),
      artifactIds: ["calls", "identity", "boundary", "scp", "bucket"],
      fields: [
        { id: "c1", label: "C1 s3:GetObject on nexacorp-customer-records", format: "choice", options: AD, accept: ["Allowed"], coach: "Any Deny for this bucket? Then: does v2 allow it, and does the boundary?" },
        { id: "c2", label: "C2 s3:GetObject on nexacorp-reports", format: "choice", options: AD, accept: ["Denied"], coach: "Read the bucket policy's Condition against where the call came from." },
        { id: "c2why", label: "C2: deciding Sid", format: "text", accept: ["OnlyThroughOurEndpoint"], coach: "The bucket's own policy denies every principal unless the request arrives through one VPC endpoint." },
        { id: "c3", label: "C3 cloudtrail:StopLogging", format: "choice", options: AD, accept: ["Allowed"], coach: "No policy denies it; the boundary allows cloudtrail:*." },
        { id: "c4", label: "C4 ec2:RunInstances in eu-west-3", format: "choice", options: AD, accept: ["Denied"], coach: "Look at the region condition in the SCP." },
        { id: "c4why", label: "C4: deciding Sid", format: "text", accept: ["ApprovedRegionsOnly"], coach: "The SCP denies every action outside two regions, except the global services it lists." },
        { id: "c5", label: "C5 iam:CreateUser", format: "choice", options: AD, accept: ["Denied"], coach: "v2 allows everything. Does the boundary?",
          traps: [{ value: "Allowed", say: "v2's * is only half: the boundary allows iam:GetPolicyVersion and iam:CreatePolicyVersion, nothing else in IAM. An action outside the boundary is denied even with an Allow * in the identity policy." }] },
        { id: "c5why", label: "C5: deciding Sid (or implicit)", format: "text", accept: ["implicit", "re:implicit|not allowed|no allow|boundary|workloadservices"],
          coach: "No statement says Deny for CreateUser. Which layer fails to allow it?" },
      ],
      xp: 50,
      hint: "Deny anywhere wins. Without a Deny, every layer that limits the identity must allow the call.",
      where: "The Sid of each Deny statement; the Action list of the boundary's Allow.",
      worked: "C1 Allowed: no Deny, v2 allows *, the boundary allows s3:*. C2 Denied by the bucket policy's OnlyThroughOurEndpoint: the call came from the internet, not vpce-0c41e7a2b9d35f018. C3 Allowed: cloudtrail:* is in the boundary (this is how the trail was stopped). C4 Denied by the SCP's ApprovedRegionsOnly: eu-west-3 is not an approved region. C5 Denied implicitly: the boundary allows only two IAM actions, so CreateUser is never allowed.",
      debrief: "The attacker's *:* bought customer records and the ability to blind CloudTrail, not the whole account: the boundary, the SCP and one bucket policy held. That is the real blast radius for the incident call, and it tells you which data to treat as exposed.",
    },
    {
      kind: "fields",
      id: "fix",
      prompt: [
        "1. The escalation itself was the attacker writing v2. Pick the one change that would have made that impossible for this role.",
      ].join("\n"),
      artifactIds: ["boundary", "identity"],
      fields: [
        { id: "change", label: "The fix", format: "choice",
          options: [
            "Remove iam:CreatePolicyVersion from webapp-boundary",
            "Delete policy version v1",
            "Add aws:SourceIp to v1",
            "Move the account to another OU",
          ],
          accept: ["Remove iam:CreatePolicyVersion from webapp-boundary"],
          coach: "Which permission let the role rewrite its own policy, and where is it allowed?",
          traps: [
            { value: "Delete policy version v1", say: "v1 was the harmless version. The attacker created v2; deleting v1 changes nothing." },
            { value: "Add aws:SourceIp to v1", say: "The attacker replaced the default version; any condition in v1 stopped applying the moment v2 became default." },
          ] },
      ],
      xp: 15,
      hint: "A role that can edit the policy attached to itself can grant itself anything its boundary permits.",
      where: "The boundary's WorkloadServices Action list.",
      worked: "Remove iam:CreatePolicyVersion from webapp-boundary (a web app never needs it). Then even the stolen session could not create v2.",
      debrief: "Boundaries are written once and forgotten. A boundary that includes the very IAM action used for escalation is the gap a review should catch.",
    },
  ],
};
