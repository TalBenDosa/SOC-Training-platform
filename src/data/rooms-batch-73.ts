/**
 * Learning Rooms -- Batch 73
 *
 * Rooms in this batch:
 *  1. statement-run -- Statement Run: An AWS Account Incident from CloudTrail and S3 Access Logs
 *
 * A cloud case on the analysis workstation (src/lib/machine): about 150 CloudTrail delivery
 * files from two region folders, 2,800 lines of S3 server access log for the statements bucket,
 * the CLI output IR saved and the contractor's disclosure, from QuantumBank's AWS account
 * 208340629191 (eu-central-2). Image "statement-run" (src/lib/missions/machines/statementRun.ts).
 * The learner works it with zcat, jq (new on the workstation: src/lib/machine/tools/jq.ts), awk,
 * sort and uniq; the server grades it (missions in src/lib/missions/rooms/statementRun.ts).
 *
 * LOG RULES: every artefact in the image is in its source's native format; the readings use
 * another organisation (Tannenfeld Versicherung, account 111122223333) for their examples.
 */
import { STATEMENT_RUN_M1, STATEMENT_RUN_M2, STATEMENT_RUN_M3, STATEMENT_RUN_M4 } from "@/lib/missions/rooms/statementRun";

export const roomsBatch73 = [
  {
    id: "statement-run",
    title: "Statement Run: An AWS Account Incident from CloudTrail and S3 Access Logs",
    description: "Work a realistic AWS case on your own analysis workstation: a CI access key leaked in a contractor's public repository, and a bank's client statements bucket. Read the trail's delivery files with zcat and jq across two region folders, follow the key from its first foreign call through denied discovery to a role session, catch the second key it created, prove from the S3 server access log what each session downloaded, and show that the ticket marked contained was only half closed.",
    difficulty: "advanced" as const,
    category: "Cloud Security",
    estimatedMinutes: 100,
    xp: 495,
    icon: "🧾",
    prerequisites: ["aws-security"],
    tasks: [
      {
        type: "reading" as const,
        id: "statement-run-r1",
        heading: "The Case Letter",
        content: `**What this room is.** An AWS account investigation worked from the evidence a SOC really gets after a cloud key leaks: the account trail's log files as S3 delivers them, a bucket's server access logs and the AWS CLI output the responders saved, read on an analysis workstation with zcat, jq, awk, sort and uniq.
By the end you will be able to take a leaked access key and prove, call by call and object by object, what was done with it, from where, with which identities, what left the account, and what is still open.

**From:** Saskia Oberholzer, Head of Incident Response, QuantumBank Corp.
**To:** you
**Case:** QB-IR-2611-0419, AWS account 208340629191 (qb-digital-prod)

Good morning. This one is cloud only: no endpoint, no mail, just an AWS account and its logs.

**The account.** qb-digital-prod runs our digital banking back end in eu-central-2 (Zurich). One bucket matters today: qb-client-statements-prod, which holds every client's monthly statement and annual tax documents as PDFs. The e-banking portal serves them to clients; a GitLab pipeline called statements-publisher renders and uploads them. The pipeline authenticates as an IAM user, svc-statements-ci, with an access key stored in its CI variables, and assumes a role to write to the bucket. Alpenrot Digital AG, a contractor, builds that pipeline.

**What we know (all UTC).**
- Wednesday 18 November, 20:58 to 21:36: an Alpenrot developer pushed a copy of the pipeline's CI variables file to a public repository, then made it private.
- Thursday 19 November, 06:09: Alpenrot's head of delivery wrote to our security mailbox (notes/ on your workstation). Forwarded to the SOC at 07:14.
- 07:31: Lena Brunner, our IT Security Lead, deactivated the key named in the email from the console. The ticket was marked contained.
- 08:20 to 08:40: IR copied the trail's log files and the bucket's access logs for the night, and saved a few AWS CLI outputs.

**What I need from you, in this order.**
1. Was the key used by anyone but us? From where, when first, and what did they try?
2. What identities did they get from it: a role, a session, other keys?
3. What did they take from the bucket, exactly: which objects, how many, how much?
4. Is it really contained? What must happen now, and in which order?
5. ATT&CK mapping and a finding for the CISO and Compliance.

**The evidence** is mounted read-only at /cases/statement-run. Start with README.txt: it lists how each piece was collected and our own addresses. In short:
- cloudtrail/AWSLogs/208340629191/CloudTrail/<region>/2026/11/<day>/: the trail's delivery files, gzip-compressed JSON, 18 Nov 20:00 to 19 Nov 08:00.
- s3-access-logs/qb-client-statements-prod/: the bucket's server access log objects for the same window.
- aws/: list-access-keys, the user's policy, the role, the trail's settings and the bucket's logging setting, as the CLI printed them.
- notes/: Alpenrot's disclosure.

**Time.** Everything is UTC. Zurich is UTC+1 in November; do not convert.

**Rules of the house.** Work on the copy. Scratch files go to /tmp. The evidence contains key ids and session tokens: they are evidence, not credentials, and nobody uses them. Do not contact any address you find.

Thanks. Tell me the first foreign address as soon as you have it.`,
      },
      {
        type: "reading" as const,
        id: "statement-run-r2",
        heading: "Keys, Roles and the Trail: How an AWS Intrusion Writes Itself Down",
        content: `**What this reading covers.** How AWS identifies a caller (long-term and temporary access keys, IAM users, roles and role sessions), what CloudTrail records for each call and what it does not, where each record lands (regions, global services, delivery files), how S3 server access logs fill the gap that management-only trails leave, and the sequence of calls a stolen key typically produces. You will be able to read any CloudTrail record and any S3 access log line and say who did what, with which credential, from where, and which other source holds the next piece. The examples use another company, Tannenfeld Versicherung, account 111122223333, home region eu-central-2.

### How AWS knows who is calling

Every AWS API request is signed (Signature Version 4) with an **access key**: a key id, which travels with the request, and a secret, which signs it and never leaves the client. The key id's first four letters say what kind of credential it is:

| Prefix | What it is | Lives | Typical owner |
|---|---|---|---|
| \`AKIA\` | long-term access key of an IAM user (or the root user) | until deactivated or deleted | a person's CLI, a CI system, a vendor integration |
| \`ASIA\` | temporary key from AWS STS (Security Token Service), always sent with a session token | 15 minutes to 12 hours for a role session (at most 1 hour when one role assumes another); up to 36 hours from GetSessionToken | a role session: EC2 instance, Lambda, ECS task, SSO user, or anyone who assumed a role |

Other unique-id prefixes you will meet in records: \`AIDA\` (an IAM user's id), \`AROA\` (a role's id), \`AIPA\` (an EC2 instance profile), \`ANPA\` (a managed policy), \`AGPA\` (a group). An id is not a secret; it lets you join records.

An **IAM user** holds long-term keys. A **role** holds none: a principal its trust policy allows calls \`sts:AssumeRole\` and receives a temporary ASIA key for a **role session**. The caller names the session (\`roleSessionName\`). Our services name theirs predictably: EC2 uses the instance id, ECS the task id, Lambda the function name, IAM Identity Center the user's sign-in name (often an email address). **The AWS CLI and SDKs, when a profile assumes a role for you and you did not name the session, call it \`botocore-session-<Unix time>\`** (Python tools) or \`aws-go-sdk-<nanoseconds>\` (Go tools). Analogy: an IAM user's key is a house key cut for one person; a role is a hotel room, and AssumeRole is the front desk handing out a keycard that expires, with the guest's chosen name on the register.

### One CloudTrail record, field by field

CloudTrail writes one JSON record per API call. These are the fields an investigator reads, on an example from Tannenfeld:

\`\`\`
{
  "eventVersion": "1.11",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAEXAMPLEUSERID0001",
    "arn": "arn:aws:iam::111122223333:user/tf-claims-export",
    "accountId": "111122223333",
    "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
    "userName": "tf-claims-export"
  },
  "eventTime": "2026-02-03T01:12:09Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "ListUsers",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "192.0.2.7",
  "userAgent": "aws-cli/2.33.0 ... md/command#iam.list-users",
  "errorCode": "AccessDenied",
  "errorMessage": "User: arn:aws:iam::111122223333:user/tf-claims-export is not authorized to perform: iam:ListUsers on resource: arn:aws:iam::111122223333:user/ because no identity-based policy allows the iam:ListUsers action",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "...", "eventID": "...",
  "readOnly": true,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "111122223333",
  "eventCategory": "Management",
  "tlsDetails": { "tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256", "clientProvidedHostHeader": "iam.amazonaws.com" }
}
\`\`\`

| Field | Tells you | Notes |
|---|---|---|
| \`userIdentity.type\` | the kind of caller | \`IAMUser\`, \`AssumedRole\`, \`Root\`, \`AWSService\` (a service acting for you, e.g. Lambda assuming its role), \`FederatedUser\`, \`AWSAccount\` (another account), \`IdentityCenterUser\` |
| \`userIdentity.accessKeyId\` | the exact credential | AKIA for a user's key, ASIA for a session; absent for console sign-in events |
| \`userIdentity.arn\` | who, as a name | for a role session: \`arn:aws:sts::ACCOUNT:assumed-role/ROLE/SESSION\` |
| \`userIdentity.sessionContext\` | for sessions: the role (\`sessionIssuer\`), when the session began (\`creationDate\`), \`mfaAuthenticated\` | \`userName\` lives in \`sessionIssuer\`, not at the top: a filter on \`userIdentity.userName\` misses every role call |
| \`eventTime\` | when, UTC, to the second | ISO 8601 with a Z: it sorts as text |
| \`eventSource\`, \`eventName\` | which service, which API | \`sts\`, \`iam\`, \`s3\`, \`ec2\`, \`ssm\`... |
| \`awsRegion\` | which regional endpoint served it | see "Where a record lands" |
| \`sourceIPAddress\` | the caller's public address; a private 10.x address with \`vpcEndpointId\` for calls through a VPC endpoint; a service name (\`lambda.amazonaws.com\`) when a service calls for you | the pivot to everything else that address did |
| \`userAgent\` | the tool | \`aws-cli/2.x ... md/command#s3.sync\` (the CLI writes the command it ran), \`Boto3/...\`, \`aws-sdk-java/...\`, a browser string for the console |
| \`errorCode\`, \`errorMessage\` | the call was refused or failed | IAM and most services: \`AccessDenied\`; EC2: \`Client.UnauthorizedOperation\`; the message names the principal, the action and the resource |
| \`requestParameters\` | what was asked | role ARN and session name for AssumeRole, user name for CreateAccessKey |
| \`responseElements\` | what was returned, for calls that change something | AssumeRole keeps the temporary key id, expiration and assumed-role ARN (never the secret); CreateAccessKey keeps the new key id and \`createDate\`; read-only calls show \`null\` |
| \`readOnly\` | true for reads | AssumeRole is logged as read-only even though it returns a key |
| \`eventID\` | unique per record | the same eventID twice is a duplicate delivery, not two calls |

### Which calls the trail records

| Category | Examples | Recorded by a trail |
|---|---|---|
| **Management events** (control plane) | IAM changes, AssumeRole, GetCallerIdentity, ListBuckets, GetBucketPolicy, DescribeInstances, UpdateInstanceInformation | yes, by default (and 90 days of them in the free Event history even with no trail) |
| **Data events** (data plane) | S3 GetObject, PutObject, DeleteObject, ListObjects; Lambda Invoke; DynamoDB item reads | only if an **event selector** names them; charged per event |
| Insights and network activity events | unusual API call rates; API calls made through VPC endpoints | only if enabled |

So the question "what did they read from the bucket?" often has no answer in the trail. \`aws cloudtrail get-event-selectors --trail-name NAME\` shows the truth: \`"DataResources": []\` means management events only.

### Where a record lands

A multi-region trail delivers files to one S3 bucket under \`AWSLogs/ACCOUNT/CloudTrail/REGION/YYYY/MM/DD/\`, named \`ACCOUNT_CloudTrail_REGION_YYYYMMDDTHHmmZ_<16 random characters>.json.gz\`. Each file is gzip-compressed JSON: one object, \`{"Records":[ ... ]}\`. Facts that trip people up:

- **Regions.** A call is recorded in the region of the endpoint that served it. IAM is a global service: every IAM call is in **us-east-1**. So is any call a tool sends to us-east-1 because that is its configured region, which is the default many people type into \`aws configure\`. An intruder who has not yet learned your region leaves the first part of the story in a folder you may never open.
- **STS** is regional in current tools (\`sts.eu-central-2.amazonaws.com\`); records carry \`additionalEventData.RequestDetails.endpointType\` "regional" or "global" (the old global endpoint logs to us-east-1).
- **Timing.** A file is delivered about every five minutes per region with activity; a call can sit in the next file. **Records inside a file and files inside a folder are not in event order.** Always sort by \`eventTime\` after merging.
- **Duplicates** are rare but possible: same \`eventID\`.

### The S3 server access log: the bucket's own record

A bucket can log every request made to it into another bucket, as plain text, one request per line, space-separated, in a documented field order: bucket owner, bucket, \`[time]\`, remote IP, **requester**, request ID, **operation**, **key**, \`"request line"\`, **HTTP status**, error code, **bytes sent**, object size, total time, turn-around time, \`"referer"\`, \`"user agent"\`, version ID, host ID, signature version, cipher suite, authentication type, host header, TLS version, access point ARN, aclRequired and source region.

\`\`\`
79a59df9...ef2be tf-claims-archive [03/Feb/2026:01:20:44 +0000] 192.0.2.7 arn:aws:sts::111122223333:assumed-role/claims-reader/botocore-session-1770081610 3E57427F3EXAMPLE REST.GET.OBJECT claims/2026-01/c-0193.pdf "GET /claims/2026-01/c-0193.pdf HTTP/1.1" 200 - 183220 183220 88 21 "-" "aws-cli/2.33.0 ... md/command#s3.sync" - s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= SigV4 TLS_AES_128_GCM_SHA256 AuthHeader tf-claims-archive.s3.eu-central-2.amazonaws.com TLSv1.3 - - -
\`\`\`

| Field | Values you will meet |
|---|---|
| requester | an IAM user as \`arn:aws:iam::ACCOUNT:user/NAME\`; a role session as \`arn:aws:sts::ACCOUNT:assumed-role/ROLE/SESSION\`; \`-\` for anonymous requests; a 64-hex canonical id for some service and cross-account callers |
| operation | \`REST.GET.OBJECT\` (download), \`REST.PUT.OBJECT\` (upload), \`REST.HEAD.OBJECT\`, \`REST.GET.BUCKET\` (a listing: ListObjects or ListObjectsV2), \`REST.DELETE.OBJECT\`, \`REST.COPY.OBJECT_GET\` |
| request line | a listing shows its parameters: \`GET /?list-type=2&prefix=claims%2F2026-01%2F&encoding-type=url\` (\`%2F\` is \`/\`) |
| status, error code | \`200\`, \`403 AccessDenied\`, \`404 NoSuchKey\` |
| bytes sent, object size | for a complete GET they are equal; \`-\` means zero |

Two properties matter. It records **every** request, including ones a trail with no data events never sees, and including the refused ones. And it is **best effort**: records arrive within a few hours, out of order, rarely duplicated or missing. Log objects are named \`PREFIXYYYY-MM-DD-hh-mm-ss-<16 hex>\` by delivery time, not by request time. It is not a complete accounting, but it is the one a bucket without data events has.

### What a stolen key looks like, call by call

| Stage | Calls | Why | Where it shows |
|---|---|---|---|
| "Whose key is this?" | \`sts:GetCallerIdentity\` | needs no permission; returns account and ARN | trail, the key's first call from a new address |
| Look around | \`s3:ListBuckets\`, \`iam:ListUsers\`, \`ListRoles\`, \`ListAttachedUserPolicies\`, \`GetUser\`, \`ec2:DescribeInstances\` | map permissions; most are refused for a narrow key | trail: a burst of \`AccessDenied\` from one address in a few minutes |
| Become something stronger | \`sts:AssumeRole\` into a role the key may assume (its ARN often leaks with the key) | the role has the access the user lacks | trail: AssumeRole by an IAMUser, new session name, ASIA key in the response |
| Take data | \`ListObjectsV2\` then one \`GetObject\` per object (\`aws s3 sync\`) | bulk download | S3 access log or data events only |
| Stay | \`iam:CreateAccessKey\` for the same user (a second key), \`CreateUser\`, \`CreateLoginProfile\`, \`UpdateAssumeRolePolicy\` | survive the obvious fix | trail: the new key id in \`responseElements\` |

Benign look-alikes exist for each stage: a posture scanner runs the same List calls every week, services assume roles all day (type AWSService), a pipeline downloads in bulk. Telling them apart is about **address, identity, tool, schedule and sequence**, not about the API name.

### Containment that actually contains

| Credential | How to stop it | What does NOT stop it |
|---|---|---|
| a user's long-term key | \`aws iam update-access-key --status Inactive\`, then delete it | deactivating a different key of the same user; a user can hold two keys at once |
| a role session already issued | the role's **Revoke active sessions**: an inline policy (\`AWSRevokeOlderSessions\`) that denies everything for tokens whose \`aws:TokenIssueTime\` is before now | deactivating the key that assumed it: the session lives until it expires |
| the way back | remove the permission that let a key mint keys or assume roles; move CI to short-lived credentials (OIDC federation) | rotating the leaked key while the policy stays |

Order matters: first everything that can still call AWS (every key, every live session), then the permissions that created them, then the data assessment.`,
        image: {
          src: "/lesson-images/cloud/aws-intrusion-trace-map.svg",
          alt: "A map of where one AWS intrusion leaves its traces, drawn for an example account 111122223333 with home region eu-central-2. On the left, five numbered steps of the attack: a leaked long-term access key starting AKIA is first used from an unknown address with the caller's CLI set to us-east-1; IAM discovery calls are denied; the key assumes a role and receives a temporary key starting ASIA; the role session downloads objects from a bucket; the key creates a second long-term key for the same user. In the middle, three stores: the trail's us-east-1 folder for global IAM calls and calls sent to us-east-1, the trail's eu-central-2 folder for regional STS and S3 management calls, and the bucket's server access log. Arrows show steps one, two and five landing in the us-east-1 folder, step three in the eu-central-2 folder, and step four only in the server access log, because the trail records management events only. A strip at the bottom shows the chain of identifiers followed from source to source: the AKIA key in userIdentity, the session name and ASIA key in the AssumeRole response, the assumed-role ARN with the session name in the S3 log's requester field, and the new key id in the CreateAccessKey response.",
          caption: "One intrusion, three places to read it: two trail folders and the bucket's own log, joined by key ids and the role session name.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "Tannenfeld's trail records management events only. A role session named botocore-session-1770081610 downloaded files from tf-claims-archive. Where do you find which files, and why there?",
          options: [
            "In the trail's eu-central-2 folder, because S3 records every GetObject as a management event",
            "In the bucket's S3 server access log: GetObject is a data event, which this trail does not record, while the access log records every request to the bucket",
            "In the trail's us-east-1 folder, because S3 is a global service",
            "Nowhere: without data events no AWS log can show object reads",
          ],
          answer: 1,
          explanation: "Object reads are data events: a trail records them only when an event selector names the bucket, and this one has none. The bucket's server access log records each request, with the session's assumed-role ARN as requester and the object key. GetObject is never a management event. S3 is regional; only calls sent to us-east-1 land there. And \"nowhere\" ignores the access log, which exists precisely for this.",
        },
      },
      {
        type: "question" as const,
        id: "statement-run-q1",
        question: "In Tannenfeld's trail you find two AssumeRole records for the role claims-reader, both with userIdentity.type IAMUser and the same key AKIAIOSFODNN7EXAMPLE. One has roleSessionName gitlab-ci-30418 from 192.0.2.30 with a Boto3 user agent; the other has roleSessionName botocore-session-1770081609 from 203.0.113.140 with aws-cli/2.33.0 ... md/command#s3.sync. Tannenfeld's pipeline always names its sessions after the pipeline id. What is the most defensible reading?",
        options: [
          "Both are the pipeline: botocore is the library Boto3 runs on, so the two session names mean the same thing and 203.0.113.140 is a second runner",
          "Someone used the pipeline's key with the AWS CLI from another address: a profile assumed the role and the CLI named the session, so treat the key as compromised",
          "A duplicate delivery of the first record: CloudTrail repeats records that share a key and a role, and gives the second copy a fresh session name",
          "AWS opened the second session for the pipeline: whenever a CLI is involved, the STS service creates the session itself and names it botocore",
        ],
        answer: 1,
        explanation: "botocore-session-<Unix time> is the name the CLI and SDK give a session when a profile assumes the role and nobody named it; the pipeline names its own, and the address and tool differ too, so the same key is being used by someone else. Boto3 does sit on botocore, but this pipeline's code sets its own session names, so the names are not equivalent. A duplicate delivery has the same eventID and the same content, not a different address and session. Sessions AWS opens for a service are logged with userIdentity.type AWSService, not an IAM user's key.",
        xp: 30,
      },
      {
        type: "reading" as const,
        id: "statement-run-r3",
        heading: "Your Tools for This Evidence: zcat, jq and the S3 Access Log on the Command Line",
        content: `**What this reading covers.** How to read gzip-compressed CloudTrail delivery files as one stream; jq, the command-line JSON processor, from the first filter to grouping and counting, with the exact syntax and the mistakes that cost time; a set of CloudTrail queries you will reuse in every AWS case; and how to triage an S3 server access log with awk. You will be able to answer "what did this key, this address or this session do, in order" in one command. The examples use Tannenfeld's account 111122223333.

### Reading the delivery files

\`\`\`
cd cloudtrail/AWSLogs/111122223333/CloudTrail
ls                                         # eu-central-2  us-east-1   (one folder per region with activity)
ls eu-central-2/2026/02/03 | head -3       # 111122223333_CloudTrail_eu-central-2_20260203T0105Z_k3Jd8sLq0aPz7Wmx.json.gz ...
zcat */2026/02/*/*.json.gz | jq '.Records | length' | head
\`\`\`

The shell expands \`*/2026/02/*/*.json.gz\` to every file of every region and day; \`zcat\` decompresses them into one stream of JSON objects, one per file. **jq cannot read .gz files**: \`jq . file.json.gz\` is an error, so it is always \`zcat ... | jq ...\`. Each file is one object, \`{"Records":[...]}\`, so the first filter is almost always \`.Records[]\`, which turns every file into its individual events.

### jq in one table

jq reads JSON, applies a **filter** to each input, and prints each result. A filter is a pipeline joined with \`|\`, like a shell pipeline inside one argument. Always put the filter in **single quotes** so the shell leaves \`|\`, \`$\` and \`"\` alone.

| You write | It means | Example output |
|---|---|---|
| \`.\` | the input, pretty-printed | the whole record |
| \`.eventName\`, \`.userIdentity.arn\` | a field, a nested field (missing field: \`null\`, not an error) | \`"AssumeRole"\` |
| \`.Records[]\` | every element of an array, one output each | 37 records |
| \`.Records[0]\`, \`.Records[-1]\`, \`.Records[2:5]\` | one element, the last one, a slice | |
| \`."x-amz-id-2"\` or \`.["x-amz-id-2"]\` | a field whose name is not a plain identifier | |
| \`select(COND)\` | keep the input only if COND is true | |
| \`==  !=  <  >  and  or  not\` | comparisons and logic | \`select(.eventName == "AssumeRole" and .sourceIPAddress != "192.0.2.30")\` |
| \`A // B\` | A, or B when A is null or false | \`.errorCode // "-"\` |
| \`.x?\`, \`.[]?\` | the same, but no error when the input has the wrong type | |
| \`[ ... ]\` | collect outputs into an array | \`[.Records[].eventName]\` |
| \`{a: .x, b}\` | build an object (\`{b}\` is \`{b: .b}\`) | \`{eventTime, ip: .sourceIPAddress}\` |
| \`"\\(.x) \\(.y)"\` | string interpolation | |
| \`length\` | array or object size, string length | |
| \`sort_by(.eventTime)\`, \`group_by(.x)\`, \`unique\`, \`unique_by(.x)\`, \`min_by\`, \`max_by\` | on an array | \`group_by\` returns an array of arrays, sorted by key |
| \`map(f)\` | apply f to each element | \`map(.eventName)\` |
| \`startswith("ASIA")\`, \`endswith\`, \`contains("Key")\`, \`test("^List")\`, \`ascii_downcase\` | string tests (\`test\` takes a regular expression) | |
| \`@tsv\`, \`@csv\` | an array as one tab- or comma-separated line (use with \`-r\`) | |
| \`.x as $v \\| ...\` | name a value for later in the pipeline | |

| Option | Effect |
|---|---|
| \`-r\` | print strings raw, without quotes (needed for @tsv, and for piping into grep and sort) |
| \`-c\` | one result per line, compact: easy to grep |
| \`-s\` | slurp: read all inputs into ONE array first (needed to sort or group across files) |
| \`-n\` with \`inputs\` | the same idea: \`jq -n '[inputs.Records[]] | ...'\` |
| \`--arg name value\` | pass a shell value in as \`$name\`, safely quoted |
| \`-S\` | sort object keys on output |

### CloudTrail queries you will reuse

\`\`\`
# 1. Everything one key did, in time order, across regions (one line per call)
zcat */2026/02/*/*.json.gz | jq -r --arg k AKIAIOSFODNN7EXAMPLE '.Records[] | select(.userIdentity.accessKeyId == $k)
   | [.eventTime, .awsRegion, .eventSource, .eventName, .sourceIPAddress, (.errorCode // "-")] | @tsv' | sort

# 2. Who used the account from where: identity and address pairs, counted
zcat */2026/02/*/*.json.gz | jq -r '.Records[] | [.userIdentity.arn // .userIdentity.invokedBy, .sourceIPAddress] | @tsv' | sort | uniq -c | sort -nr

# 3. Every refused call
zcat */2026/02/*/*.json.gz | jq -r '.Records[] | select(.errorCode) | [.eventTime, .eventName, .errorCode, .userIdentity.arn, .sourceIPAddress] | @tsv' | sort

# 4. Role assumptions made by users (not by services), with session name and the key returned
zcat */2026/02/*/*.json.gz | jq -c '.Records[] | select(.eventName == "AssumeRole" and .userIdentity.type == "IAMUser")
   | {eventTime, ip: .sourceIPAddress, role: .requestParameters.roleArn, session: .requestParameters.roleSessionName, key: .responseElements.credentials.accessKeyId}'

# 5. Changes to identities: who created keys, users, login profiles, or changed trust
zcat */2026/02/*/*.json.gz | jq -c '.Records[] | select(.eventName | test("^(CreateAccessKey|CreateUser|CreateLoginProfile|UpdateAssumeRolePolicy|AttachUserPolicy|PutUserPolicy)$")) | {eventTime, eventName, by: .userIdentity.arn, req: .requestParameters, resp: .responseElements}'

# 6. Counting by a field across all files: slurp first
zcat */2026/02/*/*.json.gz | jq -s '[.[].Records[]] | group_by(.eventName) | map({eventName: .[0].eventName, n: length}) | sort_by(-.n) | .[:10]'

# 7. Everything a role session did (in the trail: management calls only)
zcat */2026/02/*/*.json.gz | jq -r '.Records[] | select(.userIdentity.arn | tostring | endswith("/botocore-session-1770081609")) | [.eventTime, .eventName] | @tsv'
\`\`\`

The idiom \`jq -r '... | @tsv' | sort | uniq -c | sort -nr\` is the same filter-cut-count you use on any log: jq does the cutting, the shell does the counting. For counting, the shell is often simpler than \`group_by\`.

### Mistakes that cost an hour

| Mistake | Symptom | Fix |
|---|---|---|
| \`jq . file.json.gz\` | an error: jq reads JSON text | \`zcat file.json.gz \\| jq .\` |
| reading one region folder | the story starts in the middle | always \`*/YYYY/MM/*/\`, then sort |
| filtering role calls on \`.userIdentity.userName\` | role sessions disappear (their user name is in \`sessionContext.sessionIssuer.userName\`) | filter on \`.userIdentity.arn\` or the access key |
| \`select(.errorCode == "AccessDenied" or "Client.UnauthorizedOperation")\` | every record passes: \`or\` tests the bare string, and any string is true | repeat the field: \`select(.errorCode == "AccessDenied" or .errorCode == "Client.UnauthorizedOperation")\`, or simply \`select(.errorCode)\` |
| \`group_by\` without \`-s\` | groups inside one file only | \`jq -s '[.[].Records[]] \\| group_by(...)'\` |
| double quotes around the filter | the shell eats \`$k\` and backslashes | single quotes, and \`--arg\` for values |
| trusting file order | wrong first and last events | sort on eventTime |

### The S3 server access log with awk

Each line splits on spaces. Because the request line and the user agent contain spaces, count fields from the left only up to the referer:

| awk field | Holds |
|---|---|
| \`$3\` \`$4\` | \`[03/Feb/2026:01:20:44\` \`+0000]\` |
| \`$5\` | remote IP |
| \`$6\` | requester |
| \`$8\` | operation |
| \`$9\` | key |
| \`$10\` \`$11\` \`$12\` | \`"GET\` \`/path?query\` \`HTTP/1.1"\` |
| \`$13\` | HTTP status |
| \`$14\` | error code |
| \`$15\` | bytes sent (\`-\` for zero) |
| \`$16\` | object size |
| \`$17\` \`$18\` | total time, turn-around time (milliseconds) |
| \`$19\` | referer |
| \`$20\` onward | user agent (several fields), then version ID, host ID, SigV4, cipher, authentication type, host header, TLS version, access point ARN, aclRequired, source region (\`$NF\`) |

\`\`\`
cat s3-access-logs/tf-claims-archive/* | wc -l                                         # all log objects together
cat s3-access-logs/tf-claims-archive/* | awk '{print $6}' | sort | uniq -c | sort -nr  # requests per requester
cat s3-access-logs/tf-claims-archive/* | awk '{print $8}' | sort | uniq -c             # operations
cat s3-access-logs/tf-claims-archive/* | awk '$13 == 403'                              # refused requests
cat s3-access-logs/tf-claims-archive/* | grep 'botocore-session-1770081609' | awk '$8 == "REST.GET.OBJECT" {n++; b += $15} END {print n, b}'
cat s3-access-logs/tf-claims-archive/* | grep 'botocore-session-1770081609' | sort -k3,3 | head -2    # first requests in time order
\`\`\`

\`grep ' 403 '\` is a trap: it also matches a total time of 403 milliseconds. Test the field. The bracketed time sorts as text within one month (\`sort -k3,3\`). Log objects are named by delivery, so \`cat\` of all of them is not in time order. \`awk\` sums bytes exactly; divide by 1,000,000 for MB.

### The workstation

Type \`help\` for the tool list; \`jq --help\` for jq's options. Up and Down walk your history, Tab completes a path, and a click on a file in the evidence tree puts its path at the prompt. Each mission step offers starting commands: they type the command for you, and you still press Enter.`,
        image: {
          src: "/lesson-images/cloud/jq-and-s3-log-fields.svg",
          alt: "Two panels. The top panel follows one shell pipeline over CloudTrail files from an example account, stage by stage: zcat turns the gzip-compressed delivery files into JSON text, one object per file with a Records array; jq's .Records[] turns each file into its individual events; select keeps the events whose userIdentity.accessKeyId equals one key; an array of eventTime, awsRegion, eventName, sourceIPAddress and errorCode with a default of a dash becomes a tab-separated line with @tsv, printed raw with -r; sort puts the lines in time order across files and regions. The bottom panel splits one S3 server access log line into its awk fields: 1 bucket owner, 2 bucket, 3 and 4 the time, 5 remote IP, 6 requester, 7 request ID, 8 operation, 9 key, 10 to 12 the request line, 13 HTTP status, 14 error code, 15 bytes sent, 16 object size, 17 and 18 total and turn-around time, 19 referer, and 20 onward the user agent followed by the TLS and endpoint fields, with source region last.",
          caption: "The two skills of this case on one page: a jq pipeline that turns delivery files into one key's timeline, and which awk field of an S3 access log line holds what.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On Tannenfeld's evidence you run `zcat */2026/02/*/*.json.gz | jq '.Records | group_by(.eventName) | map({n: .[0].eventName, c: length})'` to count calls per API. The counts look far too small and the same API appears many times. Why, and what fixes it?",
          options: [
            "group_by only works on strings, so the eventName values must be converted with tostring before they are grouped",
            "Each file is a separate input, so jq groups inside each file; slurp first: jq -s '[.[].Records[]] | group_by(.eventName) | ...'",
            "zcat drops records when it is given more than one file at a time, so the delivery files must be decompressed one by one",
            "group_by needs its input sorted by the same key first, so sort_by(.eventName) must come in front of group_by",
          ],
          answer: 1,
          explanation: "jq runs the filter once per input, and every file is one input, so each file is grouped on its own. -s reads all inputs into one array first, and [.[].Records[]] flattens them into one list of events. group_by groups any values, strings or not. zcat concatenates every file it is given. group_by sorts by itself; sorting first changes nothing.",
        },
      },
      {
        type: "question" as const,
        id: "statement-run-q2",
        question: "Tannenfeld's key AKIAIOSFODNN7EXAMPLE belongs to the IAM user tf-claims-export. You run `zcat */2026/02/*/*.json.gz | jq -r '.Records[] | select(.userIdentity.userName == \"tf-claims-export\") | .eventName' | sort | uniq -c` and see 3 calls, yet the bucket's access log shows hundreds of downloads by a session of a role that only this user may assume. What explains the gap?",
        options: [
          "The trail dropped most of the user's calls because they arrived faster than CloudTrail could write them, so the record is incomplete",
          "Role-session calls name the role, not the user (userName sits in sessionIssuer), and the downloads are data events this trail never held",
          "jq's select stops after the first three matches unless the -s option is given, so the remaining calls are silently skipped",
          "The user's other calls were made from another AWS account, so they were written to that account's trail and not to this one",
        ],
        answer: 1,
        explanation: "Once the key assumes a role, every call that follows is made by the role session, whose identity names the role; a filter on the user's name sees only the calls signed with the user's own key. The downloads themselves are GetObject data events, which this trail never recorded, so even a correct filter would only find the session's management calls. CloudTrail does not drop calls for speed. select passes every match; -s changes how inputs are grouped, not how many match. Nothing in the role or the log points to another account.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "statement-run-mt1",
        heading: "Which Field Answers It?",
        instructions: "Match each question you ask in an AWS key investigation to the field or artifact that answers it directly.",
        pairs: [
          { id: "a", left: "Which exact credential signed this call?", right: "userIdentity.accessKeyId in the CloudTrail record" },
          { id: "b", left: "Which temporary key did a role assumption hand out?", right: "responseElements.credentials.accessKeyId of AssumeRole" },
          { id: "c", left: "Which key id did a newly created key get?", right: "responseElements.accessKey.accessKeyId of CreateAccessKey" },
          { id: "d", left: "Which objects did a role session download?", right: "requester and key fields of the S3 server access log" },
          { id: "e", left: "Does the trail record object reads at all?", right: "DataResources in get-event-selectors" },
          { id: "f", left: "Was the call refused?", right: "errorCode and errorMessage" },
          { id: "g", left: "Which tool and command made the call?", right: "userAgent (md/command# for the AWS CLI)" },
        ],
        explanation: "The key that signed a call is in userIdentity; keys that a call RETURNED are in responseElements, for AssumeRole (the temporary key, never the secret) and for CreateAccessKey (the new key's id). Object reads are data events: the event selectors say whether the trail records them, and the bucket's access log records them regardless, naming the requester and the key. errorCode marks a refused or failed call. The CLI writes its command into the user agent.",
        xp: 40,
      },
      STATEMENT_RUN_M1,
      STATEMENT_RUN_M2,
      STATEMENT_RUN_M3,
      STATEMENT_RUN_M4,
      {
        type: "ordering" as const,
        id: "statement-run-o1",
        heading: "Rebuild the Night and the Morning",
        instructions: "Put the events of the case in the order they happened (UTC, 18 and 19 November).",
        items: [
          { id: "e", text: "The role session starts downloading statements/2026-10/" },
          { id: "b", text: "iam:ListUsers is refused for the leaked key" },
          { id: "g", text: "The second key assumes the role from a new address" },
          { id: "a", text: "The leaked key asks GetCallerIdentity in us-east-1" },
          { id: "d", text: "The leaked key assumes qb-statements-publisher in eu-central-2" },
          { id: "h", text: "Lena Brunner deactivates the leaked key" },
          { id: "c", text: "The leaked key itself is refused a listing of the statements bucket" },
          { id: "f", text: "The leaked key creates a second access key for svc-statements-ci" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "g", "h"],
        explanation: "21:44:07 GetCallerIdentity, 21:45:02 ListUsers refused, 21:51:58 the bucket listing refused (S3 access log), 21:52:31 AssumeRole, 21:53:05 the download begins, 22:31:07 CreateAccessKey, 06:13:20 the second key's AssumeRole, 07:31:15 the leaked key deactivated. The refused listing is why the role came next; the second key had to exist before it could open the morning session; and the deactivation came after both, which is why it did not contain them.",
        xp: 40,
      },
    ],
  },
];
