/**
 * Room "statement-run": an AWS account investigation on the analysis workstation
 * (src/lib/machine), over QuantumBank's trail files, the statements bucket's S3 server
 * access logs and the CLI output IR saved (image "statement-run",
 * src/lib/missions/machines/statementRun.ts). The learner works it with zcat, jq, awk,
 * sort and uniq.
 *
 *   m1  the leaked key's first foreign calls and what they tried     (fields, fields)
 *   m2  the role session and the second key                          (fields, fields)
 *   m3  what left the bucket: the S3 server access log                (fields, fields)
 *   m4  what is still open, the credential cut, the finding           (fields, fields, report)
 *
 * Every answer below was read off the image with the workstation's own tools;
 * statementRun.case.test.ts runs those commands and checks they still agree.
 * Mission text names no real domain (the fixture check in missions.integrity.test.ts),
 * so service hosts are named by their service, never by their DNS name.
 */
import type { MissionTask } from "../types";

const MENTOR = "Saskia Oberholzer, Head of Incident Response, QuantumBank";
const MACHINE = "statement-run";

const KEY1 = "AKIAUSXRZEW3CEXAMPLE";
const KEY2 = "AKIAYI2XLRQAYEXAMPLE";
const ASIA1 = "ASIAX4SSNJLQ2EXAMPLE";
const SESSION1 = "botocore-session-1795038750";
const SESSION2 = "botocore-session-1795068799";
const CT = "cloudtrail/AWSLogs/208340629191/CloudTrail";
const ALL = `zcat ${CT}/*/2026/11/*/*.json.gz`;
const S3LOG = "s3-access-logs/qb-client-statements-prod/*";

const OURS = {
  "192.0.2.44": "192.0.2.44 is QuantumBank's own GitLab runner (README.txt): the statements pipeline assumed the role from there at 20:30 and 01:30 with Boto3, as it does every night.",
  "198.51.100.140": "198.51.100.140 is Arcfile AG, the archive vendor, listed in README.txt. It uses its own IAM user, svc-archive-sync, never the CI key.",
  "192.0.2.47": "192.0.2.47 is the security tooling host: the weekly posture scan at 03:00, which reads every IAM user and bucket setting by design.",
  "192.0.2.80": "192.0.2.80 is QuantumBank's staff egress: Lena Brunner in the console the next morning.",
} as const;
const ours = (ips: (keyof typeof OURS)[]) => ips.map(ip => ({ value: ip, say: OURS[ip] }));

// ─── M1. The leaked key's first calls ──────────────────────────────────────────

export const STATEMENT_RUN_M1: MissionTask = {
  type: "mission",
  id: "statement-run-m1",
  heading: "The Key on the Wrong Side of the Internet",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Saskia has the contractor's email open beside the evidence. \"A key in a public repository for thirty-eight minutes. Maybe nobody saw it; maybe somebody did. Do not start from what the key is allowed to do. Start from what the trail says it DID, and from where.\"",
  objective: "Name the key's IAM user, then the first call made with it from an address that is not ours: time, API, region and source address; then what the caller tried next.",
  steps: [
    {
      kind: "fields", id: "first-call", xp: 35,
      prompt: "Whose key is it (IAM **user**), and what was the **first call** made with it from an address that is not QuantumBank's: **time** (UTC), **API** (eventName), **region** (awsRegion) and **source address**?",
      fields: [
        {
          id: "user", label: "IAM user of the leaked key", format: "account", accept: ["svc-statements-ci"],
          coach: "Select the events whose userIdentity.accessKeyId is the key in the disclosure and print userIdentity.userName.",
          traps: [{ value: "svc-archive-sync", say: "svc-archive-sync is the archive vendor's user, with its own key. Filter on the key id from the disclosure, not on an address." }],
        },
        {
          id: "time", label: "Time (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-18 21:44:07", "21:44"], tolerance: 0,
          coach: "Sort every event of that key by eventTime, across BOTH region folders, and skip our own runner.",
          traps: [
            { value: "20:30", say: "20:30:12 is the GitLab runner (192.0.2.44): the nightly pipeline, before the repository was even public." },
            { value: "21:52", say: "21:52:31 is the first call in the eu-central-2 folder. Something happened earlier, in a folder you have not read." },
            { value: "21:51", say: "21:51:58 is in the bucket's access log, not the trail, and it is not the first: read the us-east-1 folder." },
          ],
        },
        {
          id: "event", label: "API (eventName)", format: "text", accept: ["GetCallerIdentity", "sts:GetCallerIdentity", "re:^(sts[:.])?get-?caller-?identity$"],
          coach: "The first thing anyone does with a found key is ask whose it is.",
          traps: [
            { value: "AssumeRole", say: "AssumeRole came eight minutes later, in the home region. The first call was a question, not an action." },
            { value: "ListBuckets", say: "ListBuckets was the second call, 32 seconds after the first." },
          ],
        },
        {
          id: "region", label: "Region (awsRegion)", format: "choice", options: ["eu-central-2", "us-east-1", "eu-central-1", "eu-west-1"], accept: ["us-east-1"],
          coach: "Read awsRegion on that event. If you only searched the eu-central-2 folder, the first call is not there: the caller's CLI sent it to another region's endpoint.",
          traps: [{ value: "eu-central-2", say: "QuantumBank works in eu-central-2, but the caller's CLI did not know that yet: its first calls went to the region its own profile was set to, and were logged in the us-east-1 folder." }],
        },
        {
          id: "ip", label: "Source address", format: "ip", accept: ["203.0.113.57"],
          coach: "sourceIPAddress of that event.",
          traps: [...ours(["192.0.2.44", "198.51.100.140"]), { value: "198.51.100.23", say: "198.51.100.23 appears the next morning, with a different key. It was not the first." }],
        },
      ],
      hint: "jq does not read .gz files: decompress with zcat and pipe. Select on userIdentity.accessKeyId, print time, region, eventName and source address with @tsv, then sort: the delivery files are not in time order and the regions sit in different folders.",
      where: `\`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${KEY1}") | [.eventTime, .awsRegion, .eventName, .sourceIPAddress, (.errorCode // "-")] | @tsv' | sort\``,
      try: ["cat README.txt", "cat notes/alpenrot-disclosure.eml.txt", `ls ${CT}/`, `${ALL} | jq '.Records | length' | head -3`],
      worked: "```\n2026-11-18T20:30:12Z  eu-central-2  AssumeRole         192.0.2.44    -\n2026-11-18T21:44:07Z  us-east-1     GetCallerIdentity  203.0.113.57  -\n2026-11-18T21:44:39Z  us-east-1     ListBuckets        203.0.113.57  -\n...\n```\nThe key belongs to **svc-statements-ci**. Its first call from outside was **GetCallerIdentity** at **21:44:07 UTC**, in **us-east-1**, from **203.0.113.57**, eight minutes after the repository went private. The user agent is the AWS CLI v2 (`md/command#sts.get-caller-identity`), not the runner's Boto3.",
      debrief: "GetCallerIdentity needs no permission and answers \"which account and which user is this key\": it is the first call of almost every stolen-key session, and the reason a key's first-ever call from a new address is worth an alert. The region is the other lesson: IAM and anything sent to us-east-1 land in the us-east-1 folder, so an investigation that reads only the home region misses the start.",
    },
    {
      kind: "fields", id: "discovery", xp: 35,
      prompt: "Between 21:44 and 21:48 the caller explored. How many calls were **refused**, which call **listed the account's buckets**, which **IAM call succeeded**, and what **tool** sent them?",
      fields: [
        {
          id: "denied", label: "Refused calls (from 203.0.113.57, before 21:50)", format: "int", accept: ["5"], tolerance: 0,
          coach: "Count the events of the key from that address with an errorCode. Not every service uses the same error code.",
          traps: [
            { value: "4", say: "Four is the AccessDenied count. EC2 refuses with its own code, Client.UnauthorizedOperation: count it too." },
            { value: "6", say: "Six counts ListAccessKeys too, but that call has no errorCode: the user may list its own keys." },
          ],
        },
        {
          id: "buckets", label: "Call that listed the buckets", format: "text", accept: ["ListBuckets", "s3:ListBuckets", "re:^(s3[:.])?list-?buckets$"],
          coach: "The user policy has one S3 permission that works on every bucket name in the account.",
          traps: [{ value: "ListObjectsV2", say: "ListObjectsV2 lists the objects INSIDE one bucket. It is a data event, so it is not in this trail at all." }],
        },
        {
          id: "iamok", label: "IAM call that succeeded", format: "text", accept: ["ListAccessKeys", "iam:ListAccessKeys", "re:^(iam[:.])?list-?access-?keys$"],
          coach: "Among the IAM calls from that address before 21:50, one has no errorCode.",
          traps: [{ value: "CreateAccessKey", say: "CreateAccessKey succeeded too, but at 22:31, after the download. The question is about the first four minutes." }],
        },
        {
          id: "tool", label: "Tool", format: "choice",
          options: ["AWS CLI v2 on Linux", "Boto3 from the GitLab runner", "The AWS console in a browser", "The AWS SDK for Java"],
          accept: ["AWS CLI v2 on Linux"],
          coach: "Read userAgent.",
          traps: [{ value: "Boto3 from the GitLab runner", say: "Boto3 is what the pipeline uses from 192.0.2.44. These calls carry aws-cli/2.33.7 and the command name." }],
        },
      ],
      hint: "Keep the same filter and add the error code. The user agent of the CLI ends with the command that made each call (md/command#...).",
      where: `\`${ALL} | jq -r '.Records[] | select(.sourceIPAddress=="203.0.113.57") | [.eventTime, .eventName, (.errorCode // "-"), .userAgent] | @tsv' | sort | head -12\``,
      try: [`${ALL} | jq -r '.Records[] | select(.errorCode) | [.eventTime, .eventName, .errorCode] | @tsv' | sort`],
      worked: "```\n21:45:02  ListUsers                 AccessDenied\n21:45:20  GetUser                   AccessDenied\n21:45:41  ListAttachedUserPolicies  AccessDenied\n21:46:05  ListAccessKeys            -\n21:46:30  ListRoles                 AccessDenied\n21:47:12  DescribeInstances         Client.UnauthorizedOperation\n```\n**5** refused calls; **ListBuckets** (21:44:39) gave them every bucket name; **ListAccessKeys** worked, because the user may manage its own keys; the tool is the **AWS CLI v2 on Linux** (`aws-cli/2.33.7 ... md/command#iam.list-users`).",
      debrief: "A burst of refused List and Describe calls from one new address is discovery (T1087.004 for users and roles, T1580 for instances), and the refusals are as useful as the successes: they map what the key could NOT do, which is why the caller turned to the one thing it could (a role it already knew from the leaked file). The 03:00 posture scan runs the same IAM lists every week; its address, role and schedule are what make it benign.",
    },
  ],
};

// ─── M2. The role session and the second key ───────────────────────────────────

export const STATEMENT_RUN_M2: MissionTask = {
  type: "mission",
  id: "statement-run-m2",
  heading: "A Borrowed Role and a Spare Key",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The CI user can do almost nothing by itself,\" Saskia says, \"and that is exactly why it can assume the publisher role. The leaked file had the role ARN in it. Show me the session they opened, then everything that key did to make sure it could come back.\"",
  objective: "Name the role session the caller opened (session name, temporary key, time), then the second access key: when it was made, its id, the policy statement that allowed it, and its first uses.",
  steps: [
    {
      kind: "fields", id: "role", xp: 35,
      prompt: "The caller's **AssumeRole**: which **role**, at what **time** (UTC), with which **session name**, and which **temporary key** (ASIA...) did it receive?",
      fields: [
        { id: "role", label: "Role name", format: "text", accept: ["qb-statements-publisher", "re:^(arn:aws:iam::208340629191:role/)?qb-statements-publisher$"], coach: "requestParameters.roleArn of the AssumeRole made from the caller's address." },
        {
          id: "time", label: "Time (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-18 21:52:31", "21:52"], tolerance: 0,
          traps: [
            { value: "20:30", say: "20:30:12 is the pipeline (gitlab-ci-48117) from our runner." },
            { value: "01:30", say: "01:30:09 is the second pipeline run (gitlab-ci-48123)." },
            { value: "06:13", say: "06:13:20 is a SECOND session, the next morning, with another key. The question is the night." },
          ],
        },
        {
          id: "session", label: "Role session name", format: "text", accept: [SESSION1],
          coach: "requestParameters.roleSessionName. The CLI makes one up when the caller does not choose it.",
          traps: [
            { value: "gitlab-ci-48117", say: "gitlab-ci-48117 is our pipeline's session name: the pipeline names its sessions after the GitLab pipeline id." },
            { value: SESSION2, say: `${SESSION2} is the morning session. The night one was opened at 21:52:31.` },
          ],
        },
        {
          id: "asia", label: "Temporary access key id", format: "text", accept: [ASIA1],
          coach: "responseElements.credentials.accessKeyId. AssumeRole is logged as read-only, yet its response is kept (all but the secret).",
        },
      ],
      hint: "Select AssumeRole events made by an IAM user (userIdentity.type) and print who, from where, the session name and the returned key.",
      where: `\`${ALL} | jq -c '.Records[] | select(.eventName=="AssumeRole" and .userIdentity.type=="IAMUser") | {eventTime, ip: .sourceIPAddress, key: .userIdentity.accessKeyId, role: .requestParameters.roleArn, session: .requestParameters.roleSessionName, tmp: .responseElements.credentials.accessKeyId}'\``,
      try: [`${ALL} | jq -r '.Records[] | select(.eventName=="AssumeRole") | .userIdentity.type' | sort | uniq -c`],
      worked: "```\n{\"eventTime\":\"2026-11-18T20:30:12Z\",\"ip\":\"192.0.2.44\",...,\"session\":\"gitlab-ci-48117\",...}\n{\"eventTime\":\"2026-11-18T21:52:31Z\",\"ip\":\"203.0.113.57\",\"key\":\"" + KEY1 + "\",\"role\":\"arn:aws:iam::208340629191:role/qb-statements-publisher\",\"session\":\"" + SESSION1 + "\",\"tmp\":\"" + ASIA1 + "\"}\n```\nRole **qb-statements-publisher**, at **21:52:31 UTC**, session **" + SESSION1 + "**, temporary key **" + ASIA1 + "**, in eu-central-2 this time.",
      debrief: "botocore-session-<epoch> is the name the AWS CLI gives a role session when a profile assumes the role for you; our pipeline always names its own. That session name is the pivot to the next source: every request the session makes carries it, in the trail's userIdentity.arn and in the bucket's access log (requester). Most AssumeRole events in a trail are AWS services (type AWSService: EC2, Lambda, ECS) refreshing credentials; an IAMUser assuming a role from a new address is the one to read.",
    },
    {
      kind: "fields", id: "spare", xp: 40,
      prompt: "Later the same night the key created a **second access key**. When (UTC), what is its **id**, which **statement** (Sid) of the user's policy allowed it, and when was the new key **first used** and from which address did it come back **in the morning**?",
      fields: [
        { id: "created", label: "Created (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-18 22:31:07", "22:31"], tolerance: 0 },
        { id: "key", label: "New access key id", format: "text", accept: [KEY2], coach: "responseElements.accessKey.accessKeyId of CreateAccessKey.", traps: [{ value: KEY1, say: "That is the leaked key: it CREATED the new one. Read the response, not the caller." }] },
        {
          id: "sid", label: "Policy statement (Sid)", format: "text", accept: ["SelfServiceKeyRotation"],
          coach: "IR saved the user's inline policy in aws/. Find the statement whose actions include iam:CreateAccessKey.",
          traps: [{ value: "AssumeStatementsPublisher", say: "That statement allows the role. Key creation comes from another one, written so the pipeline could rotate its own key." }],
        },
        {
          id: "firstuse", label: "First use of the new key (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-18 22:33:02", "22:33"], tolerance: 0,
          traps: [{ value: "06:12", say: "06:12:44 is its first use from a NEW address. Two minutes after it was made, the caller already tested it from the same host." }],
        },
        {
          id: "morningip", label: "Address that used it in the morning", format: "ip", accept: ["198.51.100.23"],
          traps: [{ value: "203.0.113.57", say: "203.0.113.57 is the night host, which also tested the key at 22:33. In the morning it came from somewhere else." }, ...ours(["192.0.2.80"])],
        },
      ],
      hint: "CreateAccessKey is an IAM call: us-east-1 folder. Then select every event whose userIdentity.accessKeyId is the new key. The policy is JSON: jq can find the statement whose Action mentions CreateAccessKey.",
      where: `\`${ALL} | jq '.Records[] | select(.eventName=="CreateAccessKey") | .responseElements'\`, then \`jq '.PolicyDocument.Statement[]' aws/iam-get-user-policy_svc-statements-ci.json\`, then \`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="NEWKEY") | [.eventTime, .eventName, .sourceIPAddress] | @tsv' | sort\`.`,
      try: ["ls aws/", "jq -r '.PolicyDocument.Statement[].Sid' aws/iam-get-user-policy_svc-statements-ci.json"],
      worked: "```\n\"accessKey\": { \"userName\": \"svc-statements-ci\", \"accessKeyId\": \"" + KEY2 + "\", \"status\": \"Active\", \"createDate\": \"Nov 18, 2026, 10:31:07 PM\" }\n{ \"Sid\": \"SelfServiceKeyRotation\", \"Action\": [\"iam:CreateAccessKey\", ...], \"Resource\": \"arn:aws:iam::208340629191:user/${aws:username}\" }\n2026-11-18T22:33:02Z  GetCallerIdentity  203.0.113.57\n2026-11-19T06:12:44Z  GetCallerIdentity  198.51.100.23\n2026-11-19T06:13:20Z  AssumeRole         198.51.100.23\n2026-11-19T07:46:30Z  GetCallerIdentity  198.51.100.23\n```\nCreated **22:31:07**, key **" + KEY2 + "**, allowed by **SelfServiceKeyRotation** (any user may manage its OWN keys), tested at **22:33:02**, back in the morning from **198.51.100.23**.",
      debrief: "A second key is the quiet way to survive the obvious fix: whoever deactivates the leaked key leaves this one working. ATT&CK files it as T1098.001 (Additional Cloud Credentials). The self-rotation statement is common and reasonable for humans with MFA; for a CI user whose key lives in a file, it hands persistence to anyone who reads the file. CreateAccessKey's response is in the trail, so the new key id is never a mystery: the secret is.",
    },
  ],
};

// ─── M3. What left the bucket ──────────────────────────────────────────────────

export const STATEMENT_RUN_M3: MissionTask = {
  type: "mission",
  id: "statement-run-m3",
  heading: "What Left the Bucket",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The trail shows a role session and then... nothing,\" Saskia says. \"Compliance needs to know which client documents left, how many, and how much. If the trail cannot tell us, find the log that can.\"",
  objective: "Explain why the trail holds no object reads, then use the bucket's server access log: the key's own refused listing, and what each attacker session downloaded.",
  steps: [
    {
      kind: "fields", id: "where", xp: 30,
      prompt: "Why are there **no GetObject events** in the trail, and what did the **leaked key itself** get when it tried to list the statements bucket (**time** UTC and **HTTP status**)?",
      fields: [
        {
          id: "why", label: "Why the trail has no object reads", format: "choice",
          options: [
            "The trail records management events only: its event selector has no data resources",
            "The caller deleted the GetObject events from the log files",
            "GetObject is never logged by any AWS service",
            "Object reads are logged only in us-east-1, which was not collected",
          ],
          accept: ["The trail records management events only: its event selector has no data resources"],
          coach: "IR saved the trail's event selectors in aws/.",
          traps: [
            { value: "The caller deleted the GetObject events from the log files", say: "Nothing in the trail shows a write to its bucket, the files are as delivered, and log file validation is on. The events were never recorded." },
            { value: "GetObject is never logged by any AWS service", say: "S3 data events record GetObject when a trail or event data store selects them, and the bucket's server access log records every request. This trail selects none." },
          ],
        },
        {
          id: "time", label: "Refused listing (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-18 21:51:58", "21:51"], tolerance: 0,
          coach: "In the access log the requester of a long-term key is the IAM user's ARN. Look for it.",
        },
        {
          id: "status", label: "HTTP status", format: "int", accept: ["403"], tolerance: 0,
          coach: "Field 13. The error code is field 14.",
          traps: [{ value: "200", say: "200 is what the ROLE got a minute later (21:53:05). The user itself has no s3:ListBucket on this bucket." }],
        },
      ],
      hint: "The selectors file says what the trail records. In the access log, the requester field ($6) is the IAM user's ARN for a long-term key and the assumed-role ARN with the session name for a role session.",
      where: `\`jq '.EventSelectors' aws/cloudtrail-get-event-selectors.json\`, then \`cat ${S3LOG} | grep 'user/svc-statements-ci'\` and read fields 3, 8, 13 and 14.`,
      try: ["jq . aws/cloudtrail-get-event-selectors.json", "ls s3-access-logs/qb-client-statements-prod | head", `cat ${S3LOG} | wc -l`, `cat ${S3LOG} | awk '{print $6}' | sort | uniq -c | sort -nr | head`],
      worked: "```\n\"EventSelectors\": [ { \"ReadWriteType\": \"All\", \"IncludeManagementEvents\": true, \"DataResources\": [], ... } ]\n... [18/Nov/2026:21:51:58 +0000] 203.0.113.57 arn:aws:iam::208340629191:user/svc-statements-ci ... REST.GET.BUCKET - \"GET /?list-type=2&prefix=&delimiter=%2F&encoding-type=url HTTP/1.1\" 403 AccessDenied 243 ...\n```\nThe trail records **management events only** (DataResources is empty). The key's own listing at **21:51:58** got **403** AccessDenied, which is why the caller assumed the role 33 seconds later.",
      debrief: "Data events (GetObject, PutObject, ListObjectsV2 on a bucket) cost money per event, so many trails leave them off; the bucket's server access log is then the only record of who read what. It is best-effort and arrives late and out of order, which is why you sort it. Note what this pair of lines proves: the key alone could not read the bucket, the role could.",
    },
    {
      kind: "fields", id: "night", xp: 40,
      prompt: "The **night session** (" + SESSION1 + "): how many **objects** did it download, from which **prefix**, and how many **bytes** in total?",
      fields: [
        {
          id: "count", label: "Objects downloaded (GET)", format: "int", accept: ["1412"], tolerance: 0,
          coach: "Count the session's lines whose operation ($8) is REST.GET.OBJECT.",
          traps: [{ value: "1414", say: "1414 counts the two REST.GET.BUCKET lines too: those are the listings (ListObjectsV2), not downloads." }],
        },
        {
          id: "prefix", label: "Prefix", format: "text", accept: ["statements/2026-10/", "statements/2026-10", "re:^(s3://qb-client-statements-prod/)?statements/2026-10/?$"],
          traps: [{ value: "tax-documents/2025/", say: "tax-documents/2025/ is the morning session's prefix." }],
        },
        {
          id: "bytes", label: "Bytes sent in total", format: "number", placeholder: "e.g. 123456789 or 123 MB", accept: ["346157511"], tolerance: 4000000,
          coach: "Sum field 15 (bytes sent) over those GET lines with awk.",
        },
      ],
      hint: "grep the session name, keep REST.GET.OBJECT lines, count them and sum their bytes. The request line of the first listing shows the prefix, URL-encoded (%2F is /).",
      where: `\`cat ${S3LOG} | grep ${SESSION1} | awk '$8=="REST.GET.OBJECT" {n++; b+=$15} END {print n, b}'\`, and \`... | grep ${SESSION1} | awk '$8=="REST.GET.BUCKET"'\` for the prefix.`,
      try: [`cat ${S3LOG} | grep -c ${SESSION1}`, `cat ${S3LOG} | awk '{print $8}' | sort | uniq -c`],
      worked: "```\n$ cat " + S3LOG + " | grep " + SESSION1 + " | awk '$8==\"REST.GET.OBJECT\" {n++; b+=$15} END {print n, b}'\n1412 346157511\n\"GET /?list-type=2&prefix=statements%2F2026-10%2F&encoding-type=url HTTP/1.1\" 200 ...\n```\n**1,412** objects from **statements/2026-10/** (every client's October statement), **346,157,511 bytes** (about 346 MB), 21:53:05 to 22:19, with `md/command#s3.sync` in the user agent.",
      debrief: "One GET per object after one listing per thousand keys is the shape of `aws s3 sync` or `cp --recursive`: bulk collection, not a client opening a statement. The portal's own reads in the same log come from the VPC (10.62.x.x) one at a time, through a different role. Bytes sent ($15) is what left; object size ($16) is what was stored: for a complete GET they are equal.",
    },
    {
      kind: "fields", id: "morning", xp: 30,
      prompt: "The **morning session**: its **session name**, the **prefix** it took, and how many **objects**.",
      fields: [
        { id: "session", label: "Session name", format: "text", accept: [SESSION2], traps: [{ value: SESSION1, say: "That is the night session. The morning one was opened at 06:13:20 with the second key." }] },
        { id: "prefix", label: "Prefix", format: "text", accept: ["tax-documents/2025/", "tax-documents/2025", "re:^(s3://qb-client-statements-prod/)?tax-documents/2025/?$"] },
        { id: "count", label: "Objects downloaded", format: "int", accept: ["640"], tolerance: 0, traps: [{ value: "641", say: "641 includes the listing line (REST.GET.BUCKET)." }] },
      ],
      hint: "The trail gives you the session name (the AssumeRole made with the second key); the access log gives you what it did.",
      where: `\`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${KEY2}" and .eventName=="AssumeRole") | .requestParameters.roleSessionName'\`, then the same awk as the night, on that session.`,
      worked: "Session **" + SESSION2 + "** (AssumeRole at 06:13:20 with " + KEY2 + " from 198.51.100.23), prefix **tax-documents/2025/**, **640** objects (about 162 MB), 06:14:02 to 06:31.",
      debrief: "The second key was not a spare for emergencies: it was used for a second collection, after the night's, and after the leaked key had been shown in public. Two sessions, two prefixes, two addresses: the finding must count both, or Compliance notifies too few clients.",
    },
  ],
};

// ─── M4. What is still open, ATT&CK, the finding ───────────────────────────────

const PROOF = [
  "No successful call signed by either key, or by a publisher-role session issued before the revoke, after the change",
  "No call from 203.0.113.57 or 198.51.100.23 after the change",
  "No call signed by the leaked key after 07:31",
  "No new objects in the statements bucket after the change",
];

export const STATEMENT_RUN_M4: MissionTask = {
  type: "mission",
  id: "statement-run-m4",
  heading: "Closed, or Only Half Closed",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Lena deactivated the leaked key at 07:31,\" Saskia says. \"The ticket says contained. Tell me if it is, tell me how we cut it properly, and write the finding I can send to the CISO and to Compliance.\"",
  objective: "Prove what is still open after the 07:31 change, plan the cut of every credential, and write the finding with the containment in the right order.",
  steps: [
    {
      kind: "fields", id: "open", xp: 35,
      prompt: "After Lena's change, which **key** still works, what is the **last time** (UTC) it was used in the evidence, and what must be done **first**?",
      fields: [
        {
          id: "key", label: "Key still active", format: "text", accept: [KEY2],
          coach: "IR's list-access-keys output shows the status of each key at 08:21.",
          traps: [{ value: KEY1, say: "That is the key Lena deactivated (UpdateAccessKey, status Inactive, 07:31:15)." }],
        },
        {
          id: "last", label: "Its last use (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-19 07:46:30", "07:46"], tolerance: 0,
          traps: [{ value: "06:13", say: "06:13:20 is the morning AssumeRole. The key was used again AFTER Lena's change." }],
        },
        {
          id: "first", label: "First containment action now", format: "choice",
          options: [
            "Deactivate the second key, then revoke the role's active sessions",
            "Delete the leaked key; the role sessions expire by themselves within the hour",
            "Block 203.0.113.57 at the firewall",
            "Turn on S3 data events for the bucket",
          ],
          accept: ["Deactivate the second key, then revoke the role's active sessions"],
          coach: "What can still call AWS right now: a long-term key, and any role session already issued.",
          traps: [
            { value: "Block 203.0.113.57 at the firewall", say: "AWS APIs are reached over the internet, not through QuantumBank's firewall, and the morning came from 198.51.100.23 anyway." },
            { value: "Delete the leaked key; the role sessions expire by themselves within the hour", say: "The leaked key is already inactive; the second key is the open door, and it can mint a new role session at any time." },
            { value: "Turn on S3 data events for the bucket", say: "Worth doing for next time, but it records the next download; it does not stop it." },
          ],
        },
      ],
      hint: "Read IR's key list, then every event of the still-active key, sorted.",
      where: `\`jq -r '.AccessKeyMetadata[] | [.AccessKeyId, .Status, .CreateDate] | @tsv' aws/iam-list-access-keys_svc-statements-ci.json\`, then \`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${KEY2}") | .eventTime' | sort | tail -1\`.`,
      try: [`${ALL} | jq -r '.Records[] | select(.eventName=="UpdateAccessKey") | [.eventTime, .userIdentity.arn, .requestParameters.accessKeyId, .requestParameters.status] | @tsv'`],
      worked: "```\n" + KEY1 + "  Inactive  2025-02-03T09:15:44+00:00\n" + KEY2 + "  Active    2026-11-18T22:31:07+00:00\n2026-11-19T07:46:30Z\n```\n**" + KEY2 + "** is still **Active**, last used **07:46:30**, fifteen minutes after the ticket said contained. First: **deactivate the second key, then revoke the role's active sessions** (the role's \"Revoke active sessions\" adds a deny for tokens issued before now), then rotate or remove the CI user's keys and the self-rotation statement.",
      debrief: "Deactivating a key does not end the role sessions it already opened: temporary credentials stay valid until they expire, so the role's sessions must be revoked too (an AWSRevokeOlderSessions policy with an aws:TokenIssueTime condition). And a contained incident is one in which every credential the attacker touched or created is accounted for: the leaked key, the key it made, and the sessions both opened.",
    },
    {
      kind: "fields", id: "cut", xp: 30,
      prompt: "1. Read the two AssumeRole records into the publisher role: the role, and when each session's credentials expire.\n2. Decide what the session revoke must name and which condition key it uses.\n3. Choose the search that proves the cut held.",
      fields: [
        {
          id: "role", label: "Role whose sessions you revoke", format: "text", accept: ["qb-statements-publisher", "arn:aws:iam::208340629191:role/qb-statements-publisher"],
          coach: "requestParameters.roleArn of the attacker's AssumeRole calls.",
          traps: [{ value: "qb-statements-indexer-exec", say: "That is the Lambda's own role, assumed by the Lambda service all night. The attacker's sessions are in the publisher role." }],
        },
        {
          id: "condition", label: "Condition key the revoke policy compares", format: "text", accept: ["aws:TokenIssueTime"],
          coach: "The policy denies every session token issued before a moment. Which global condition key holds that moment?",
          traps: [{ value: "aws:CurrentTime", say: "aws:CurrentTime is the time of the request. Comparing it would block the role for everyone from now on, including the publisher's own new sessions." }],
        },
        {
          id: "expired", label: "When the morning session's credentials expired by themselves (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-19 07:13", "07:13"], tolerance: 0,
          coach: "responseElements.credentials.expiration of the 06:13:20 AssumeRole. CloudTrail writes it as \"Nov 19, 2026, 7:13:20 AM\".",
          traps: [{ value: "07:31", say: "07:31 is Lena's change to the first key. The session's own expiration is in the AssumeRole response." }],
        },
        {
          id: "proof", label: "The search that proves containment held", format: "choice", options: PROOF, accept: [PROOF[0]],
          coach: "Containment holds when nothing the attacker holds can still sign a call that succeeds.",
          traps: [
            { value: PROOF[1], say: "The second key and new role sessions can call from any address. A clean address list proves nothing." },
            { value: PROOF[2], say: "The leaked key has been inactive since 07:31. The open credentials are the second key and any session it mints." },
          ],
        },
      ],
      hint: "Both attacker AssumeRole calls name the same role. The expiration is in the response, and the revoke compares when a token was issued.",
      where: `\`${ALL} | jq -r '.Records[] | select(.eventName=="AssumeRole" and .userIdentity.type=="IAMUser") | [.eventTime, .requestParameters.roleArn, .requestParameters.roleSessionName, .responseElements.credentials.expiration] | @tsv'\``,
      worked: "Role **qb-statements-publisher**. The revoke compares **aws:TokenIssueTime** (AWSRevokeOlderSessions denies every token issued before the moment you click). The morning session expired by itself at **07:13:20**, one hour after 06:13:20: the role's MaxSessionDuration is 3600 seconds, so the open door at 07:46 was the second key, which can mint a fresh session at any time. The proof: **no successful call signed by either key or by any session of the publisher role issued before the revoke**, searched in the trail after the change.",
      debrief: "Revoking sessions is the step people skip because the key change feels final. Here the morning session happened to expire before anyone acted, but the second key could have opened a new one at 07:46, valid for another hour after its key was disabled. Every credential the attacker touched or created is cut, then a search proves it.",
    },
    {
      kind: "report", id: "finding", xp: 45,
      prompt: "The finding for the CISO and Compliance. Short sentences; every claim from the evidence you read.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Verdict, how they got in, what they took",
          checks: [
            { label: "States the verdict (true positive)", anyOf: ["true positive"] },
            { label: "Names the leaked CI key or user", anyOf: ["svc-statements-ci", "ci key", "ci user", "access key"] },
            { label: "Says client documents were downloaded", anyOf: ["download", "exfiltrat", "statements", "tax"] },
          ],
          forbidden: [
            { pattern: "re:(?<!not a )\\bfalse positive\\b", say: "A leaked key used from two unknown hosts, a role session and 2,052 downloaded client documents: nothing supports a false positive." },
            { pattern: "re:\\b(arcfile|svc-archive-sync|198\\.51\\.100\\.140)\\b[^.]{0,40}\\b(attacker|malicious|compromised)\\b", say: "Arcfile AG's hourly listing is allow-listed and uses its own user. Nothing ties it to the attack." },
          ],
        },
        {
          id: "timeline", label: "Timeline (UTC)", maxWords: 70, placeholder: "The key moments, with times",
          checks: [
            { label: "Gives the first foreign use (21:44)", anyOf: ["21:44"] },
            { label: "Gives the role session (21:52)", anyOf: ["21:52"] },
            { label: "Gives the second key (22:31)", anyOf: ["22:31"] },
            { label: "Gives the morning return (06:12 or 06:13)", anyOf: ["06:12", "06:13", "06:14"] },
          ],
        },
        {
          id: "scope", label: "Data affected", maxWords: 50, placeholder: "Which prefixes, how many objects",
          checks: [
            { label: "October statements (1,412)", anyOf: ["1412", "1,412", "2026-10"] },
            { label: "2025 tax documents (640)", anyOf: ["640", "tax-documents", "tax documents"] },
          ],
        },
        {
          id: "evidence", label: "Evidence (cite the sources)", maxWords: 60, placeholder: "Which source proves which part",
          checks: [
            { label: "Cites CloudTrail", anyOf: ["cloudtrail", "trail"] },
            { label: "Cites the S3 server access log", anyOf: ["access log", "server access", "s3 log"] },
            { label: "Cites the event selectors (no data events)", anyOf: ["data event", "event selector", "management event"] },
          ],
        },
        {
          id: "contain", label: "Containment, in order", maxWords: 90, placeholder: "What first, what next",
          checks: [
            { label: "Deactivates the second key before revoking sessions", anyOf: ["re:(" + KEY2 + "|second key|new key|2nd key|other key)[\\s\\S]*revok"] },
            { label: "Revokes the role's active sessions", anyOf: ["revoke", "sessions"] },
            { label: "Removes the self-rotation permission or the stored key from CI", anyOf: ["selfservicekeyrotation", "self-rotation", "self rotation", "createaccesskey", "oidc", "short-lived", "short lived", "policy"] },
            { label: "Hands the affected clients to Compliance (notification)", anyOf: ["compliance", "notif", "finma", "fadp", "clients"] },
          ],
        },
        {
          id: "attack", label: "ATT&CK (v19)", maxWords: 40, placeholder: "The key, the new key, the downloads",
          checks: [
            { label: "Using the leaked key: Valid Accounts: Cloud Accounts (T1078.004)", anyOf: ["t1078.004"] },
            { label: "The second key: Account Manipulation: Additional Cloud Credentials (T1098.001)", anyOf: ["t1098.001"] },
            { label: "The downloads: Data from Cloud Storage (T1530)", anyOf: ["t1530"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "True positive: the svc-statements-ci access key leaked in a contractor's public repository was used from two unknown hosts to assume the statements publisher role and download client statements and tax documents.",
          timeline: "21:44:07 first use from 203.0.113.57 (us-east-1); 21:52:31 AssumeRole, session botocore-session-1795038750; 21:53 to 22:19 download; 22:31:07 CreateAccessKey; 06:12:44 second key from 198.51.100.23, 06:13 new session and download; 07:46:30 still in use.",
          scope: "1,412 October statements (statements/2026-10/) and 640 tax documents (tax-documents/2025/), about 508 MB.",
          evidence: "CloudTrail in us-east-1 and eu-central-2 for the calls and keys, the S3 server access log for every download, and the event selectors showing management events only.",
          attack: "T1078.004 for the leaked key, T1087.004 and T1580 for the discovery, T1098.001 for CreateAccessKey, T1530 for the downloads.",
          contain: "First deactivate the second key " + KEY2 + ", then revoke the publisher role's active sessions, delete both keys, remove the SelfServiceKeyRotation statement and move CI to short-lived OIDC credentials; give Compliance the client list for notification.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts and the order, not for length.",
      where: "Everything is in your earlier answers: the key and its first calls, the role session, the second key, the two downloads, and what was still open at 07:46.",
      worked: "What: True positive: the leaked svc-statements-ci key let an outsider assume the publisher role and download client documents.\nTimeline: 21:44 first use; 21:52 role session; 22:31 second key; 06:12 return; 07:46 still active.\nScope: 1,412 statements from 2026-10 and 640 tax documents from 2025.\nEvidence: CloudTrail, the S3 server access log, the event selectors.\nContain: first deactivate the second key, then revoke the role sessions, remove the self-rotation policy, Compliance gets the client list.\nATT&CK: T1078.004, T1098.001, T1530 (with T1087.004 and T1580 for the discovery).",
      debrief: "The root causes are three settings, each of which alone would have broken the chain: a long-term key in a CI variables file, a policy that lets that key mint more keys, and a role that can read every client document with no network or source condition. A finding that names all three gives the platform team something to fix, not just something to clean.",
    },
  ],
};

export const STATEMENT_RUN_MISSIONS = { m1: STATEMENT_RUN_M1, m2: STATEMENT_RUN_M2, m3: STATEMENT_RUN_M3, m4: STATEMENT_RUN_M4 };
