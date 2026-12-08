/**
 * ai-api-key-abuse, wave 2 signature: scope the leaked Quillfeather key from a CloudTrail export of
 * everything the service user svc-npc-dialogue did on Monday afternoon, then write the containment
 * entry for the incident ticket. Applies aikey-r2 (The LLMjacking Pattern in CloudTrail) and
 * aikey-r3 (Scoping, Look-Alikes and the Response).
 *
 * The export is the SIEM's flattened CloudTrail view; the service column is the SIEM's short name for
 * eventSource. The intruder's trail matches the room's own records (la2, ac1): ListFoundationModels and
 * the failed InvokeModel from 203.0.113.77 in us-east-1, the agreement in us-west-2, then Converse at
 * volume. The twist the reading prepares: the leaked key calls GetSessionToken, and the temporary key
 * it receives keeps invoking under the same user, so pivoting on the long-term key alone undercounts.
 */
import type { MissionTask } from "../types";

const LEAK = "AKIAQF7NPCLD3EXAMPLE";
const BUILD = "AKIAQF7BUILD5EXAMPLE";
const TEMP = "ASIAQF7TMPX9EXAMPLE";
const HAIKU_EU = "eu.anthropic.claude-haiku-4-5-20251001-v1:0";
const HAIKU_US = "us.anthropic.claude-haiku-4-5-20251001-v1:0";
const SONNET_US = "us.anthropic.claude-sonnet-4-5-20250929-v1:0";
const BOTO = "Boto3/1.34.0 Python/3.11.0";
const AIO = "Python/3.11 aiohttp/3.9.5";

type Row = [string, string, string, string, string, string, string, string, string, string, string];
const ROWS: Row[] = [
  ["14:10:44", BUILD, "bedrock", "Converse", "AwsApiCall", "eu-west-1", "192.0.2.10", BOTO, "-", HAIKU_EU, "-"],
  ["14:27:02", LEAK, "bedrock", "ListFoundationModels", "AwsApiCall", "us-east-1", "203.0.113.77", AIO, "-", "-", "-"],
  ["14:31:07", LEAK, "bedrock", "InvokeModel", "AwsApiCall", "us-east-1", "203.0.113.77", AIO, "ValidationException", HAIKU_US, "-"],
  ["14:33:15", LEAK, "bedrock", "GetModelInvocationLoggingConfiguration", "AwsApiCall", "us-east-1", "203.0.113.77", AIO, "-", "-", "-"],
  ["14:36:41", LEAK, "bedrock", "CreateFoundationModelAgreement", "AwsApiCall", "us-west-2", "203.0.113.77", AIO, "-", "-", "-"],
  ["14:41:12", BUILD, "bedrock", "Converse", "AwsApiCall", "eu-west-1", "192.0.2.10", BOTO, "-", HAIKU_EU, "-"],
  ["14:52:10", BUILD, "bedrock", "Converse", "AwsApiCall", "eu-west-1", "192.0.2.10", BOTO, "-", HAIKU_EU, "-"],
  ["14:52:31", LEAK, "bedrock", "Converse", "AwsApiCall", "us-west-2", "198.51.100.44", AIO, "-", SONNET_US, "-"],
  ["14:52:33", LEAK, "bedrock", "Converse", "AwsApiCall", "us-west-2", "198.51.100.44", AIO, "-", SONNET_US, "-"],
  ["14:53:02", BUILD, "bedrock", "Converse", "AwsApiCall", "eu-west-1", "192.0.2.10", BOTO, "-", HAIKU_EU, "-"],
  ["14:53:05", LEAK, "bedrock", "ConverseStream", "AwsApiCall", "us-west-2", "198.51.100.61", AIO, "-", SONNET_US, "-"],
  ["14:53:41", LEAK, "bedrock", "ConverseStream", "AwsServiceEvent", "us-west-2", "198.51.100.61", AIO, "-", SONNET_US, "2210 / 3874"],
  ["14:58:09", LEAK, "sts", "GetSessionToken", "AwsApiCall", "us-east-1", "198.51.100.44", AIO, "-", "-", "-"],
  ["15:04:12", TEMP, "bedrock", "ConverseStream", "AwsApiCall", "us-west-2", "198.51.100.61", AIO, "-", SONNET_US, "-"],
  ["15:04:50", TEMP, "bedrock", "ConverseStream", "AwsServiceEvent", "us-west-2", "198.51.100.61", AIO, "-", SONNET_US, "1960 / 4102"],
  ["15:06:31", TEMP, "bedrock", "Converse", "AwsApiCall", "us-west-2", "198.51.100.44", AIO, "-", SONNET_US, "-"],
  ["15:10:05", BUILD, "bedrock", "Converse", "AwsApiCall", "eu-west-1", "192.0.2.10", BOTO, "-", HAIKU_EU, "-"],
];

const HEAD: Row = ["eventTime", "userIdentity.accessKeyId", "service", "eventName", "eventType", "awsRegion", "sourceIPAddress", "userAgent", "errorCode", "requestParameters.modelId", "tokens in / out"];
const W = [9, 22, 8, 39, 16, 10, 15, 27, 20, 46, 0];
const fmt = (r: Row) => r.map((c, i) => (W[i] ? c.padEnd(W[i]) : c)).join(" ").trimEnd();

const EXPORT = [
  "CloudTrail, account 444455556666, userIdentity.userName = svc-npc-dialogue, 17 Nov 2026 14:00 to 15:15 UTC",
  "",
  fmt(HEAD),
  ...ROWS.map(fmt),
].join("\n");

const KEYS = [
  "IAM user svc-npc-dialogue, access keys (from the IAM console, 17 Nov 2026 15:12 UTC)",
  "",
  `${BUILD}   Active   created 2026-02-03   used by the build pipeline (eu-west-1, from 192.0.2.10)`,
  `${LEAK}   Active   created 2026-11-03   created for a load test; the key in tools/loadtest/.env`,
].join("\n");

export const AIKEY_SCOPE: MissionTask = {
  type: "mission",
  id: "aikey-mx1",
  heading: "Scope the Leaked Key and Write the Containment Entry",
  mentor: "Wren Halloway, Security Lead, Quillfeather Games",
  story: "It is 15:12 UTC on Monday. The leaked key still works. Wren has pulled everything the service user svc-npc-dialogue did since 14:00 and the user's key list. \"Before anyone touches the key, I want the scope in the ticket: where it went, from where, and how much it ran. Then the containment steps, in the order we do them.\"",
  objective: "Scope the intruder's activity from the CloudTrail export, then write the containment entry for the ticket.",
  artifacts: [
    { id: "export", title: "CloudTrail export: svc-npc-dialogue", format: "mono", body: EXPORT },
    { id: "keys", title: "Access keys of svc-npc-dialogue", format: "mono", body: KEYS },
  ],
  steps: [
    {
      kind: "fields",
      id: "scope",
      xp: 35,
      prompt: "1. Separate the build pipeline's rows from the intruder's by access key ID.\n2. Follow the intruder into any credentials it created for itself.\n3. Fill in the scope: first call, the Region where models ran, addresses, the temporary key and the number of successful invocations.",
      artifactIds: ["export", "keys"],
      fields: [
        {
          id: "first", label: "First call by the leaked key (UTC)", format: "utc", accept: ["14:27"],
          coach: "The first row signed with the load-test key.",
        },
        {
          id: "region", label: "Region where the intruder ran models", format: "text", accept: ["us-west-2"],
          coach: "Look only at the invocations that succeeded. Where did the model answer?",
          traps: [
            { value: "us-east-1", say: "In us-east-1 the intruder only listed models, checked access with a call built to fail and read the logging setting. No model ran there." },
            { value: "eu-west-1", say: "eu-west-1 is where the build pipeline's key works. None of the intruder's rows is there." },
          ],
        },
        {
          id: "ips", label: "Source addresses the intruder used", format: "set", item: "ip",
          placeholder: "IP addresses, separated by commas",
          accept: ["203.0.113.77", "198.51.100.44", "198.51.100.61"],
          coach: "Collect the addresses from every intruder row, on both of the intruder's keys.",
          traps: [{ value: "192.0.2.10", item: true, say: "192.0.2.10 is the studio's own egress, used by the build key." }],
        },
        {
          id: "temp", label: "Temporary key the intruder obtained", format: "text", accept: [TEMP],
          coach: "Read what the leaked key did at 14:58, then look for a new key ID under the same user after it.",
          traps: [{ value: BUILD, say: "That is the build pipeline's long-term key, used from the studio's address. The intruder's new key starts with ASIA." }],
        },
        {
          id: "invocations", label: "Successful model invocations by the intruder", format: "int", accept: ["5"],
          coach: "Count Converse and ConverseStream rows with eventType AwsApiCall and no error, on the leaked key and on the temporary key.",
          traps: [
            { value: "3", say: "That counts the leaked key only. The temporary key from GetSessionToken is the same intruder." },
            { value: "7", say: "Two of those rows are AwsServiceEvent stream completions. Counting them counts each streamed call twice." },
            { value: "6", say: "The 14:31 InvokeModel failed with ValidationException. It was the access check, not an invocation." },
          ],
        },
      ],
      hint: "Pivot on the access key ID, not the user name. Then follow GetSessionToken: what it returns signs calls under a new key ID.",
      where: "The userIdentity.accessKeyId column, the 14:58:09 row, and the eventType and errorCode columns for the count.",
      worked: "First call **14:27:02** (ListFoundationModels). Models ran in **us-west-2** (us-east-1 saw only the looking around). Addresses **203.0.113.77, 198.51.100.44, 198.51.100.61**. Temporary key **ASIAQF7TMPX9EXAMPLE**, issued by GetSessionToken at 14:58:09. Successful invocations **5**: 14:52:31, 14:52:33 and 14:53:05 on the leaked key, 15:04:12 and 15:06:31 on the temporary key.",
      debrief: "A search on the user name mixes the build pipeline into the intruder's trail, and a search on the leaked key alone stops at 14:58. Scoping follows the credential, including the credentials it made for itself.",
    },
    {
      kind: "report",
      id: "contain",
      xp: 30,
      prompt: "Write the containment entry for the ticket. One slot per part; the checklist reads for facts, not length.",
      slots: [
        {
          id: "first", label: "First move", maxWords: 50, placeholder: "Which key, which action, and why that action first.",
          checks: [
            { label: "the leaked key AKIAQF7NPCLD3EXAMPLE", anyOf: ["akiaqf7npcld3example", "npcld3", "load-test key", "load test key", "leaked key"] },
            { label: "set to Inactive (UpdateAccessKey)", anyOf: ["inactive", "deactivat", "updateaccesskey"] },
          ],
          forbidden: [{ pattern: "re:\\b(delete|remove) (the )?(leaked |load.?test )?key (first|now|immediately)", say: "Deleting is final and comes last, after the application is moved to a new key. Deactivate first." }],
        },
        {
          id: "temp", label: "The temporary credentials", maxWords: 50, placeholder: "What stops the ASIA key, and why the first move does not.",
          checks: [
            { label: "a deny-all policy on svc-npc-dialogue for credentials issued before now", anyOf: ["deny", "revoke older sessions", "aws:tokenissuetime", "tokenissuetime"] },
            { label: "why: the temporary key keeps working after the long-term key is Inactive", anyOf: ["asia", "temporary", "session token", "getsessiontoken", "36 hours"] },
          ],
        },
        {
          id: "keep", label: "What keeps running", maxWords: 40, placeholder: "The honest workload on the same user.",
          checks: [{ label: "the build key AKIAQF7BUILD5EXAMPLE stays active or is rotated with the pipeline", anyOf: ["akiaqf7build5example", "build5", "build key", "build pipeline", "pipeline"] }],
        },
        {
          id: "verify", label: "Verification", maxWords: 40, placeholder: "What you search for after the change.",
          checks: [{ label: "no successful call by svc-npc-dialogue's intruder keys after the change", anyOf: ["no further", "no more", "no new", "no successful", "none after", "nothing after"] }],
        },
        {
          id: "gaps", label: "Close the gaps", maxWords: 60, placeholder: "The agreement, the model, the ceiling.",
          checks: [
            { label: "delete the agreement made in us-west-2 (DeleteFoundationModelAgreement) or deny that model", anyOf: ["deletefoundationmodelagreement", "agreement"] },
            { label: "a quota or budget ceiling", anyOf: ["quota", "budget", "limit", "ceiling"] },
          ],
        },
      ],
      hint: "Follow the reading's order: revoke, cover the temporary credentials, verify, then the gaps the intruder opened. Name the keys by ID.",
      where: "The key list for the two keys, the 14:58 and 14:36 rows for what the intruder created.",
      worked: "First: set AKIAQF7NPCLD3EXAMPLE to Inactive with UpdateAccessKey; it can be switched back if a real application breaks, and deleting comes last. Temporary credentials: attach a deny-all policy to svc-npc-dialogue for credentials issued before now (aws:TokenIssueTime), because ASIAQF7TMPX9EXAMPLE from GetSessionToken keeps working for up to 36 hours. Keep: the build key AKIAQF7BUILD5EXAMPLE keeps the pipeline running. Verify: no successful call on either intruder key after the change. Gaps: DeleteFoundationModelAgreement for the agreement made in us-west-2 and deny that model, then a token quota and a budget alarm.",
      debrief: "Containment is written in the order it is done, and each step answers something the scope found: the leaked key, the session key it minted, the honest key that must survive, and the agreement the intruder left behind.",
      solution: {
        slots: {
          first: "Set AKIAQF7NPCLD3EXAMPLE to Inactive with UpdateAccessKey, because it can be undone; deleting comes last.",
          temp: "Attach a deny-all policy for credentials issued before now (aws:TokenIssueTime), because the ASIA key from GetSessionToken keeps working.",
          keep: "The build key AKIAQF7BUILD5EXAMPLE keeps the build pipeline running.",
          verify: "No successful call on either intruder key after the change.",
          gaps: "DeleteFoundationModelAgreement for the us-west-2 agreement, deny that model, and set a token quota and a budget alarm.",
        },
      },
    },
  ],
};
