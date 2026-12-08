import type { RoomExperience } from "./types";

// "Operation Statement Run" for the "statement-run" room: an AWS account case on the analysis
// workstation (src/lib/machine), QuantumBank (fictional), its statements bucket in eu-central-2.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (case letter) | r2 (keys, roles, the trail), q1, r3 (zcat, jq, S3 log), q2, mt1 |
// m1 (first foreign calls) | m2 (role session, second key) | m3 (the bucket log) | m4 (open doors,
// ATT&CK, finding), o1 (boss).
// The missions ARE the practice: every step is worked on the workstation over the case image
// ("statement-run", src/lib/missions/machines/statementRun.ts). The two teaching readings carry field
// labs on ANOTHER company (Tannenfeld Versicherung, account 111122223333, its own keys, sessions and
// bucket), so no lab hands over a graded answer. Signature mechanic: a jq console over delivery files.
// No films. Scene: the island campus, with this case's own buildings (FacilityStatementRun).

const KEY = "AKIAI44QH8DHBEXAMPLE";
const NEWKEY = "AKIAJ5WQXR3TPEXAMPLE";
const SESS = "botocore-session-1770081242";
const ASIA = "ASIAQZ7RLKP4MEXAMPLE";
const CLI = (cmd: string) => `aws-cli/2.33.0 md/awscrt#0.29.0 ua/2.1 os/linux#6.8.0-45-generic md/arch#x86_64 lang/python#3.13.7 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#${cmd}`;
const row = (t: string, region: string, event: string, type: string, who: string, ip: string, err: string, extra = "") =>
  `${t}  ${region.padEnd(12)}  ${event.padEnd(25)}  ${type.padEnd(11)}  ${who.padEnd(22)}  ${ip.padEnd(20)}  ${err}${extra ? "  " + extra : ""}`;

const TIMELINE_SORTED = [
  `2026-02-03T00:58:30Z\teu-central-2\tsts.amazonaws.com\tAssumeRole\t192.0.2.30\t-`,
  `2026-02-03T01:09:41Z\tus-east-1\tsts.amazonaws.com\tGetCallerIdentity\t203.0.113.140\t-`,
  `2026-02-03T01:10:05Z\tus-east-1\ts3.amazonaws.com\tListBuckets\t203.0.113.140\t-`,
  `2026-02-03T01:10:30Z\tus-east-1\tiam.amazonaws.com\tListUsers\t203.0.113.140\tAccessDenied`,
  `2026-02-03T01:10:52Z\tus-east-1\tiam.amazonaws.com\tListRoles\t203.0.113.140\tAccessDenied`,
  `2026-02-03T01:11:20Z\tus-east-1\tec2.amazonaws.com\tDescribeInstances\t203.0.113.140\tClient.UnauthorizedOperation`,
  `2026-02-03T01:14:03Z\teu-central-2\tsts.amazonaws.com\tAssumeRole\t203.0.113.140\t-`,
  `2026-02-03T01:41:17Z\tus-east-1\tiam.amazonaws.com\tCreateAccessKey\t203.0.113.140\t-`,
];
const TIMELINE_UNSORTED = [TIMELINE_SORTED[0], TIMELINE_SORTED[6], TIMELINE_SORTED[2], TIMELINE_SORTED[1], TIMELINE_SORTED[4], TIMELINE_SORTED[3], TIMELINE_SORTED[7], TIMELINE_SORTED[5]];

export const STATEMENT_RUN: RoomExperience = {
  roomId: "statement-run",
  codename: "Operation Statement Run",
  theme: "rootaccount",
  handler: { name: "Saskia Oberholzer", role: "Head of Incident Response, QuantumBank Corp." },
  briefing: [
    "QuantumBank Corp. One AWS account, one bucket of client statements, and a CI key that spent thirty-eight minutes in a public repository.",
    "The key was deactivated this morning. The ticket says contained.",
    "Nobody has yet read what the key did while it was out there.",
    "Saskia Oberholzer has the trail's delivery files and the bucket's access logs on your workstation. Follow the key, every identity it opened, and every object that left.",
  ],
  mission: "On your analysis workstation: read the trail across both region folders with zcat and jq, find the key's first foreign call, the role session and the second key it created, prove from the S3 access log what each session downloaded, and show what is still open.",
  estimate: "~100 min",
  look: { primary: "#c4b5fd", secondary: "#7dd3fc", warn: "#fca5a5" },
  scene: "facilitystatementrun",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "The Case Letter",
      topic: "The account and its bucket · the leak · what IR collected",
      tagline: "Read the letter",
      building: "reception",
      taskIds: ["statement-run-r1"],
    },
    {
      id: "mechanics",
      label: "Keys, Roles, the Trail and jq",
      topic: "AKIA and ASIA keys · role sessions and their names · CloudTrail record fields · management vs data events · regions and delivery files · S3 server access log fields · jq filters, select, @tsv, -s and group_by · awk on the access log",
      tagline: "Learn the identities and the tools",
      building: "lab",
      taskIds: ["statement-run-r2", "statement-run-q1", "statement-run-r3", "statement-run-q2", "statement-run-mt1"],
    },
    {
      id: "first",
      label: "The First Foreign Call",
      topic: "one key across two region folders · GetCallerIdentity · refused discovery · the user agent",
      tagline: "Who used the key, and where first?",
      building: "control",
      taskIds: ["statement-run-m1"],
    },
    {
      id: "role",
      label: "A Borrowed Role",
      topic: "AssumeRole by an IAM user · the session name · CreateAccessKey · the policy that allowed it",
      tagline: "Which identities did the key open?",
      building: "office",
      taskIds: ["statement-run-m2"],
    },
    {
      id: "bucket",
      label: "The Bucket's Own Log",
      topic: "event selectors · requester and operation · counting downloads and bytes with awk",
      tagline: "What left, exactly?",
      building: "vault",
      taskIds: ["statement-run-m3"],
    },
    {
      id: "close",
      label: "Half Closed",
      topic: "the key still active · revoking sessions · ATT&CK mapping · the finding · the timeline",
      tagline: "Close it in the right order",
      building: "ticket",
      taskIds: ["statement-run-m4", "statement-run-o1"],
      boss: true,
    },
  ],
  briefings: {
    "statement-run-r2": [
      {
        kind: "anatomy",
        title: "One AssumeRole Record, Field by Field",
        hints: ["userIdentity is the caller who asked for the role, often an IAM user with an AKIA key.","requestParameters.roleArn and roleSessionName say which role and what the session is called.","responseElements.credentials.accessKeyId is the new ASIA key: search for it to find everything the session did."],
        teaches: "Reading an AssumeRole record field by field: who assumed the role, the session name, and the temporary key the session then uses. It practices the second reading's keys, roles and role sessions. On the job this record links a leaked long-term key to everything its role session did.",
        primer: {"title":"The record that hands out a session","points":["userIdentity is the caller who asked for the role, often an IAM user with an AKIA key.","requestParameters.roleArn and roleSessionName say which role and what the session is called.","responseElements.credentials.accessKeyId is the new ASIA key: search for it to find everything the session did."],"example":{"label":"Worked example: a different account","lines":["userIdentity.arn: arn:aws:iam::444455556666:user/ci-deploy (AKIA... key)","requestParameters.roleArn: arn:aws:iam::444455556666:role/release-writer, roleSessionName: build-7731","responseElements.credentials.accessKeyId: ASIAEXAMPLE2R7TQ4M1Z","Next: search the trail for ASIAEXAMPLE2R7TQ4M1Z, not for the role name."]}},
        prompt: "A record from Tannenfeld Versicherung's trail (account 111122223333). Scan each field and learn what it tells you before you read hundreds of them.",
        source: "CloudTrail · eu-central-2 · 111122223333_CloudTrail_eu-central-2_20260203T0120Z_...json.gz",
        fields: [
          { key: "userIdentity.type", value: "IAMUser", note: "A user's long-term key signed this call. Services assuming roles show AWSService; role sessions show AssumedRole." },
          { key: "userIdentity.accessKeyId", value: KEY, note: "AKIA: a long-term key. This is the credential to follow through every other record." },
          { key: "eventSource / eventName", value: "sts.amazonaws.com / AssumeRole", note: "The Security Token Service handing out a temporary key for a role." },
          { key: "awsRegion", value: "eu-central-2", note: "The regional STS endpoint served it, so it sits in the eu-central-2 folder. IAM calls of the same key would be in us-east-1." },
          { key: "sourceIPAddress", value: "203.0.113.140", note: "The caller's public address. Tannenfeld's pipeline calls from 192.0.2.30." },
          { key: "userAgent", value: CLI("s3.ls"), note: "The AWS CLI v2. The md/command# part names the command: here a profile that assumes the role before running aws s3 ls." },
          { key: "requestParameters.roleSessionName", value: SESS, label: "session name", note: "botocore-session-<Unix time>: the name the CLI makes up when a profile assumes a role and nobody chose one. The pipeline names its own sessions gitlab-ci-<id>." },
          { key: "responseElements.credentials.accessKeyId", value: ASIA, label: "the temporary key", note: "ASIA: the key the session will sign with. Kept in the log even though AssumeRole is read-only; the secret is never logged." },
          { key: "responseElements.credentials.expiration", value: "Feb 3, 2026, 2:14:03 AM", note: "One hour. Deactivating the AKIA key does not shorten it: the role's sessions must be revoked." },
          { key: "readOnly", value: "true", note: "AssumeRole changes nothing in the account, so CloudTrail calls it read-only. Do not filter it out with readOnly == false." },
        ],
        summary: "Tannenfeld's export key, from an address that is not its pipeline's, used the CLI to open a role session that will appear everywhere as assumed-role/claims-reader/" + SESS + ", signing with " + ASIA + ".",
        fieldNote: "On the job this record comes out of `zcat ... | jq '.Records[] | select(.eventName==\"AssumeRole\" and .userIdentity.type==\"IAMUser\")'`; the session name is what you grep for next, in the trail's userIdentity.arn and in the bucket's access log.",
      },
      {
        kind: "reader",
        title: "One Key Across Two Folders",
        hints: ["The runner is 192.0.2.30. Read the us-east-1 lines too.","A refused call still lands in the trail, with errorCode."],
        teaches: "Following one access key through a night's trail merged from two region folders, including global-service records filed under us-east-1. It practices the second reading's section on where each record lands. On the job reading one region's folder alone misses half of what a key did.",
        prompt: "Tannenfeld's trail for one night, every record of the key " + KEY + " and a few neighbors, merged from both region folders and sorted by eventTime (one line per record, as jq -r ... | @tsv | sort prints it).",
        source: "zcat */2026/02/*/*.json.gz | jq -r ... | sort  ·  account 111122223333",
        header: ["eventTime             awsRegion     eventName                  type         identity                sourceIPAddress       errorCode"],
        lines: [
          row("2026-02-03T00:41:12Z", "eu-central-2", "AssumeRole", "AWSService", "lambda", "lambda.amazonaws.com", "-", "session=tf-claims-indexer"),
          row("2026-02-03T00:58:30Z", "eu-central-2", "AssumeRole", "IAMUser", KEY, "192.0.2.30", "-", "session=gitlab-ci-30411"),
          row("2026-02-03T01:05:02Z", "eu-central-2", "UpdateInstanceInformation", "AssumedRole", "ASIAV2PN7HWQ4EXAMPLE", "10.20.4.17", "-", "session=i-0b7c41e2d9a3f5b60"),
          row("2026-02-03T01:09:41Z", "us-east-1", "GetCallerIdentity", "IAMUser", KEY, "203.0.113.140", "-"),
          row("2026-02-03T01:10:05Z", "us-east-1", "ListBuckets", "IAMUser", KEY, "203.0.113.140", "-"),
          row("2026-02-03T01:10:30Z", "us-east-1", "ListUsers", "IAMUser", KEY, "203.0.113.140", "AccessDenied"),
          row("2026-02-03T01:10:52Z", "us-east-1", "ListRoles", "IAMUser", KEY, "203.0.113.140", "AccessDenied"),
          row("2026-02-03T01:11:20Z", "us-east-1", "DescribeInstances", "IAMUser", KEY, "203.0.113.140", "Client.UnauthorizedOperation"),
          row("2026-02-03T01:14:03Z", "eu-central-2", "AssumeRole", "IAMUser", KEY, "203.0.113.140", "-", `session=${SESS}`),
          row("2026-02-03T01:14:04Z", "eu-central-2", "ListBuckets", "AssumedRole", ASIA, "203.0.113.140", "-", `session=${SESS}`),
          row("2026-02-03T02:00:07Z", "us-east-1", "ListUsers", "AssumedRole", "ASIAH3KD9TZQ6EXAMPLE", "192.0.2.31", "-", "session=tf-posture-weekly"),
        ],
        notes: {
          0: "Lambda assuming its execution role: a service at work, type AWSService, no key of a user.",
          1: "Tannenfeld's own pipeline from its runner (192.0.2.30), naming its session after the pipeline id.",
          2: "An SSM agent on an EC2 instance checking in every five minutes through a VPC endpoint (private address).",
          4: "The second call from the new address. The first one asked who the key belongs to.",
          10: "The weekly posture scan from the security host: the same API as line 5, allowed, on schedule, from a known role.",
        },
        objectives: [
          { id: "first", type: "line", task: "Tap the key's first call from an address that is not Tannenfeld's runner.", hint: "The runner is 192.0.2.30. Read the us-east-1 lines too.", answer: [3], why: "01:09:41, GetCallerIdentity from 203.0.113.140, in us-east-1: the caller's CLI was set to us-east-1, so the start of the story is not in the home region's folder at all." },
          { id: "session", type: "value", task: "Which session name did the outsider's AssumeRole open?", hint: "The AssumeRole line from 203.0.113.140.", answer: [SESS], why: "botocore-session-1770081242, a name the CLI generated: the pipeline's sessions are named gitlab-ci-<id>. Every later call of that session carries it." },
          { id: "refused", type: "count", task: "How many lines show a refused call?", hint: "Two services, two error codes.", answer: 3, match: "AccessDenied|UnauthorizedOperation", why: "ListUsers and ListRoles (AccessDenied, IAM) and DescribeInstances (Client.UnauthorizedOperation, EC2). Count both codes, or you miss EC2." },
        ],
        lesson: "One key, two folders, one sorted timeline: the outside story starts in us-east-1 with a question (GetCallerIdentity), runs through refused discovery, and turns into a role session whose name is the thread to every later record.",
        primer: {
          title: "Reading a key's timeline",
          points: [
            "AKIA is a user's long-term key; ASIA is a session's temporary key.",
            "IAM calls are always in us-east-1; regional calls are in the region the tool was set to.",
            "A refused call still lands in the trail, with errorCode.",
          ],
          example: { label: "A service, not a person", lines: [row("2026-02-03T00:12:44Z", "eu-central-2", "AssumeRole", "AWSService", "ecs-tasks", "ecs-tasks.amazonaws.com", "-")] },
        },
        fieldNote: "On the job this is query 1 of the tools reading, filtered on the key from the leak report; then the same filter on the session name and the new key ids you find.",
      },
    ],
    "statement-run-r3": [
      {
        kind: "terminal",
        title: "jq on Tannenfeld's Trail",
        hints: ["Each delivery file is one JSON object: {\"Records\": [...]}.",".Records[] turns files into events; select keeps the ones you want.","-r with @tsv prints one line per event for sort, uniq and grep."],
        teaches: "Answering investigation questions from raw CloudTrail delivery files with zcat and jq: filter by key, list calls, group and count. It practices the third reading's jq queries. On the job this is how you work a trail export when no SIEM holds it.",
        prompt: "Tannenfeld's trail files for the night of 3 February are on the bench. Use zcat and jq to answer each task. The key from the leak report is " + KEY + ".",
        shell: "bash",
        host: "analyst@casebench:/cases/tf-0203/cloudtrail/AWSLogs/111122223333/CloudTrail$",
        commands: [
          { match: "ls\\s*", help: "ls                                        the region folders", output: "eu-central-2  us-east-1" },
          { match: "ls\\s+(-\\w+\\s+)?(eu-central-2|us-east-1)/2026/02/03/?(\\s*\\|\\s*head.*)?", help: "ls eu-central-2/2026/02/03 | head -3        the delivery files", output: "111122223333_CloudTrail_eu-central-2_20260203T0005Z_k3Jd8sLq0aPz7Wmx.json.gz\n111122223333_CloudTrail_eu-central-2_20260203T0010Z_Q8vNw2LmRt5YpXc1.json.gz\n111122223333_CloudTrail_eu-central-2_20260203T0015Z_bH4sKe9TjU0rWq6A.json.gz" },
          { match: "jq\\s+.*\\.json\\.gz.*", help: "jq . FILE.json.gz                          (try it: jq reads JSON text, not gzip)", output: "jq: error: eu-central-2/2026/02/03/111122223333_CloudTrail_eu-central-2_20260203T0005Z_k3Jd8sLq0aPz7Wmx.json.gz: gzip-compressed file, not read (jq reads JSON text: zcat ... | jq ...)" },
          { match: "zcat\\s+.*\\|\\s*jq\\s+(-c\\s+)?'?\\.Records\\s*\\|\\s*length'?(\\s*\\|\\s*head.*)?", help: "zcat */2026/02/*/*.json.gz | jq '.Records | length' | head   records per file", output: "12\n9\n14\n11\n10\n13\n9\n12\n11\n10" },
          { match: "zcat\\s+.*\\|\\s*jq\\s+-r\\s+.*accessKeyId.*AKIAI44QH8DHBEXAMPLE.*@tsv'?\\s*\\|\\s*sort\\s*", help: "zcat */2026/02/*/*.json.gz | jq -r '.Records[] | select(.userIdentity.accessKeyId==\"KEY\") | [.eventTime, .awsRegion, .eventSource, .eventName, .sourceIPAddress, (.errorCode // \"-\")] | @tsv' | sort", output: TIMELINE_SORTED.join("\n") },
          { match: "zcat\\s+.*\\|\\s*jq\\s+-r\\s+.*accessKeyId.*AKIAI44QH8DHBEXAMPLE.*@tsv'?\\s*", help: "the same without | sort                     (see why you sort)", output: TIMELINE_UNSORTED.join("\n") },
          { match: "zcat\\s+.*\\|\\s*jq\\s+.*select\\(\\s*\\.errorCode\\s*\\).*", help: "zcat */2026/02/*/*.json.gz | jq -r '.Records[] | select(.errorCode) | [.eventTime, .eventName, .errorCode] | @tsv'   refused calls", output: "2026-02-03T01:10:52Z\tListRoles\tAccessDenied\n2026-02-03T01:10:30Z\tListUsers\tAccessDenied\n2026-02-03T01:11:20Z\tDescribeInstances\tClient.UnauthorizedOperation" },
          { match: "zcat\\s+.*\\|\\s*jq\\s+.*CreateAccessKey.*", help: "zcat */2026/02/*/*.json.gz | jq '.Records[] | select(.eventName==\"CreateAccessKey\") | .responseElements'   a new key", output: `{\n  "accessKey": {\n    "userName": "tf-claims-export",\n    "accessKeyId": "${NEWKEY}",\n    "status": "Active",\n    "createDate": "Feb 3, 2026, 1:41:17 AM"\n  }\n}` },
          { match: "zcat\\s+.*\\|\\s*jq\\s+(-\\w+\\s+)*-s\\s+.*group_by\\(\\s*\\.eventName\\s*\\).*", help: "zcat */2026/02/*/*.json.gz | jq -s -c '[.[].Records[]] | group_by(.eventName) | map({e: .[0].eventName, n: length}) | sort_by(-.n) | .[:3]'", output: `[{"e":"UpdateInstanceInformation","n":288},{"e":"AssumeRole","n":41},{"e":"GetSecretValue","n":36}]` },
          { match: "zcat\\s+.*\\|\\s*jq\\s+.*group_by\\(\\s*\\.eventName\\s*\\).*", help: "(group_by without -s groups each file on its own)", output: `[{"e":"UpdateInstanceInformation","n":3},{"e":"AssumeRole","n":1}]\n[{"e":"UpdateInstanceInformation","n":3}]\n[{"e":"GetSecretValue","n":1},{"e":"UpdateInstanceInformation","n":3}]\n...` },
        ],
        objectives: [
          { id: "region", task: "In which region (awsRegion) did the key's first call from outside land?", hint: "the timeline, sorted", answer: ["us-east-1"], why: "01:09:41 GetCallerIdentity in us-east-1: unsorted, the first line you see is the pipeline's AssumeRole and then a call from 01:14. Sorting across both folders puts the outside story's start first." },
          { id: "refused", task: "How many of the key's calls were refused?", hint: "select(.errorCode)", answer: ["3"], why: "Two AccessDenied from IAM and one Client.UnauthorizedOperation from EC2: select(.errorCode) catches every error code at once." },
          { id: "newkey", task: "Which access key id did CreateAccessKey return?", hint: "the CreateAccessKey response", answer: [NEWKEY], why: "responseElements.accessKey.accessKeyId: the new key is in the log, the secret is not. Its every call is the next timeline to build." },
          { id: "top", task: "Which API was called most often that night, across all files?", hint: "-s, then group_by", answer: ["UpdateInstanceInformation"], why: "288 SSM agent check-ins. Without -s, group_by counts inside each delivery file and every answer is wrong in the same quiet way." },
        ],
        primer: {
          title: "zcat first, then jq",
          points: [
            "Each delivery file is one JSON object: {\"Records\": [...]}.",
            ".Records[] turns files into events; select keeps the ones you want.",
            "-r with @tsv prints one line per event for sort, uniq and grep.",
          ],
          example: { label: "Events per region, from the shell", lines: ["$ zcat */2026/02/*/*.json.gz | jq -r '.Records[].awsRegion' | sort | uniq -c", "    611 eu-central-2", "     23 us-east-1"] },
        },
        fieldNote: "On a real case the same commands run on files you copied from the trail bucket (aws s3 sync s3://TRAIL-BUCKET/AWSLogs/ ./ with read-only credentials), or the same filters run as SQL in Athena or CloudTrail Lake when the volume is large.",
      },
      {
        kind: "worksheet",
        title: "What One Session Took",
        hints: ["Work from the table's columns ($3 time, $5 remote IP, $6 requester, $8 operation, $9 key). Count REST.GET.OBJECT lines of that requester only.","Add field 15 of the session's GET lines.","$13 status and $15 bytes sent."],
        teaches: "Working out from an S3 server access log which objects one role session read and how much left. It practices the third reading's access-log triage with awk. On the job these logs fill the gap when the trail records management events only.",
        prompt: "Tannenfeld's tf-claims-archive access log around the role session, cut to the fields that matter (awk '{print $3, $5, $6, $8, $9, $13, $15}'). Work out what left.",
        caption: "S3 server access log, tf-claims-archive, 3 Feb 2026 (requester shortened to its last part)",
        columns: ["$3 time", "$5 remote IP", "$6 requester", "$8 operation", "$9 key", "$13", "$15 bytes"],
        rows: [
          ["[03/Feb/2026:01:13:40", "203.0.113.140", "user/tf-claims-export", "REST.GET.BUCKET", "-", "403", "243"],
          ["[03/Feb/2026:01:14:31", "203.0.113.140", `assumed-role/claims-reader/${SESS}`, "REST.GET.BUCKET", "-", "200", "61204"],
          ["[03/Feb/2026:01:14:32", "203.0.113.140", `assumed-role/claims-reader/${SESS}`, "REST.GET.OBJECT", "claims/2026-01/c-0001.pdf", "200", "120511"],
          ["[03/Feb/2026:01:14:33", "203.0.113.140", `assumed-role/claims-reader/${SESS}`, "REST.GET.OBJECT", "claims/2026-01/c-0002.pdf", "200", "98144"],
          ["[03/Feb/2026:01:14:35", "203.0.113.140", `assumed-role/claims-reader/${SESS}`, "REST.GET.OBJECT", "claims/2026-01/c-0003.pdf", "200", "143002"],
          ["[03/Feb/2026:01:14:39", "10.20.4.17", "assumed-role/claims-portal/7f3e0c2a91b84d55", "REST.GET.OBJECT", "claims/2026-01/c-0002.pdf", "200", "98144"],
          ["[03/Feb/2026:01:14:41", "203.0.113.140", `assumed-role/claims-reader/${SESS}`, "REST.GET.OBJECT", "claims/2026-01/c-0004.pdf", "200", "87310"],
          ["[03/Feb/2026:01:14:43", "203.0.113.140", `assumed-role/claims-reader/${SESS}`, "REST.GET.OBJECT", "claims/2026-01/c-0005.pdf", "200", "110233"],
        ],
        questions: [
          { id: "gets", q: "How many objects did the session download?", hint: "Count REST.GET.OBJECT lines of that requester only.", answer: ["5"], why: "c-0001 to c-0005. The REST.GET.BUCKET line is the listing, and the 10.20.4.17 line is the claims portal (another role, a private address) serving one client." },
          { id: "bytes", q: "How many bytes did those downloads send in total?", hint: "Add field 15 of the session's GET lines.", answer: ["559200", "559,200"], why: "120511 + 98144 + 143002 + 87310 + 110233 = 559200. On the full log: awk '$8==\"REST.GET.OBJECT\" {b+=$15} END {print b}' after a grep for the session." },
          { id: "refused", q: "Whose request was refused, as the log names it (field 6)?", hint: "The 403 line.", answer: ["user/tf-claims-export", "arn:aws:iam::111122223333:user/tf-claims-export", "tf-claims-export"], why: "The user's own key could not list the bucket (403). On the next listing line the role could: the refusal is why the caller needed the role, and it is in no trail with management events only." },
        ],
        primer: {
          title: "Fields that matter in the access log",
          points: [
            "$6 requester: a user ARN for a long-term key, assumed-role/ROLE/SESSION for a session.",
            "$8 operation: REST.GET.OBJECT is a download, REST.GET.BUCKET a listing.",
            "$13 status and $15 bytes sent.",
          ],
          example: { label: "One upload by Tannenfeld's pipeline", lines: ["[03/Feb/2026:00:59:12 192.0.2.30 assumed-role/claims-writer/gitlab-ci-30411 REST.PUT.OBJECT claims/2026-02/c-0412.pdf 200 -"] },
        },
        fieldNote: "On the job: grep the session name from the trail's AssumeRole in the access log objects, count and sum with awk, and hand the key list ($9) to whoever must notify the owners of the data.",
      },
    ],
  },
};
